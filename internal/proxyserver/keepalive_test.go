package proxyserver

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// slowStream answers with frames, each after its wait.
func slowStream(t *testing.T, path string, frames []string, wait time.Duration) string {
	t.Helper()
	old := keepAliveAfter
	keepAliveAfter = 60 * time.Millisecond
	t.Cleanup(func() { keepAliveAfter = old })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, f := range frames {
			_, _ = io.WriteString(w, f)
			w.(http.Flusher).Flush()
			time.Sleep(wait)
		}
	}))
	defer upstream.Close()
	resp, err := http.Post(newTestServer(t, upstream).URL+path, "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

// A tool call is held back until it is whole. An agent that hears nothing
// for long takes the connection for dead.
func TestKeepAlive_WhileAToolCallIsHeld(t *testing.T) {
	frame := func(typ, rest string) string {
		return fmt.Sprintf("event: %s\ndata: {\"type\":%q%s}\n\n", typ, typ, rest)
	}
	frames := []string{
		frame("message_start", `,"message":{}`),
		frame("content_block_start", `,"index":0,"content_block":{"type":"tool_use","id":"t","name":"Write","input":{}}`),
	}
	want := `{"a":"`
	frames = append(frames, frame("content_block_delta", `,"index":0,"delta":{"type":"input_json_delta","partial_json":"{\"a\":\""}`))
	for range 20 {
		want += "x"
		frames = append(frames, frame("content_block_delta", `,"index":0,"delta":{"type":"input_json_delta","partial_json":"x"}`))
	}
	want += `"}`
	frames = append(frames, frame("content_block_delta", `,"index":0,"delta":{"type":"input_json_delta","partial_json":"\"}"}`),
		frame("content_block_stop", `,"index":0`), frame("message_stop", ""))
	got := slowStream(t, "/v1/messages", frames, 20*time.Millisecond)
	if n := strings.Count(got, "event: ping\ndata: {\"type\":\"ping\"}\n\n"); n < 2 || n > 10 {
		t.Errorf("%d pings:\n%s", n, got)
	}
	if !strings.Contains(got, fmt.Sprintf(`"partial_json":%q`, want)) || !strings.HasSuffix(got, frames[len(frames)-1]) {
		t.Errorf("the call did not come whole:\n%s", got)
	}

	chat := func(delta, finish string) string {
		return fmt.Sprintf("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":%s,\"finish_reason\":%s}]}\n\n", delta, finish)
	}
	frames = []string{chat(`{"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"write","arguments":""}}]}`, "null")}
	for range 20 {
		frames = append(frames, chat(`{"tool_calls":[{"index":0,"function":{"arguments":"1"}}]}`, "null"))
	}
	frames = append(frames, chat(`{}`, `"tool_calls"`), "data: [DONE]\n\n")
	got = slowStream(t, "/v1/chat/completions", frames, 20*time.Millisecond)
	// Here every held piece leaves an empty chunk for the agent.
	if n := strings.Count(got, "\n\n"); n < 20 {
		t.Errorf("only %d chunks:\n%s", n, got)
	}
	if !strings.Contains(got, strings.Repeat("1", 20)) {
		t.Errorf("the call did not come whole:\n%s", got)
	}
}

// A provider that has gone quiet itself must look quiet to the agent too.
func TestKeepAlive_NotForASilentProvider(t *testing.T) {
	got := slowStream(t, "/v1/messages", []string{
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	}, 250*time.Millisecond)
	if strings.Contains(got, "ping") {
		t.Errorf("a ping of our own:\n%s", got)
	}
}

func TestKeepAlive_ProvidersCommentLines(t *testing.T) {
	for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
		got := slowStream(t, path, []string{": PROCESSING\n\n", ": PROCESSING\n\n", "data: {\"x\":1}\n\n", ":\n\n", "data: [DONE]\n\n"}, 0)
		if got != ": PROCESSING\n\n: PROCESSING\n\ndata: {\"x\":1}\n\n:\n\ndata: [DONE]\n\n" {
			t.Errorf("%s: %q", path, got)
		}
	}
}
