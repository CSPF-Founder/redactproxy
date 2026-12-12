package proxyserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestIsChatCompletions(t *testing.T) {
	for path, want := range map[string]bool{
		"/v1/chat/completions":          true,
		"/api/paas/v4/chat/completions": true,
		"/chat/completions":             true,
		"/v1/chat/completions/":         true,
		"/v1/messages":                  false,
		"/v1/messages/count_tokens":     false,
		"/v1/completions":               false,
		"/v1/chat/completions/abc":      false,
	} {
		if got := isChatCompletions(path); got != want {
			t.Errorf("isChatCompletions(%q) = %v, want %v", path, got, want)
		}
	}
}

// A non-streamed Chat Completions round trip: the provider sees only
// tokens, in the system prompt and in the tool-call arguments, and the
// client gets real values back in the reply's text and arguments.
func TestProxy_ChatCompletions_TokenizesRequestDetokenizesResponse(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	tokenRe := regexp.MustCompile(`[^"\s]+@[^"\s]+`)
	var seenPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenPath = r.URL.Path
		if strings.Contains(string(body), "acmecorp-fixture") {
			t.Errorf("provider saw the real value: %s", body)
		}
		args := gjson.GetBytes(body, "messages.1.tool_calls.0.function.arguments").String()
		tok := tokenRe.FindString(args)
		if tok == "" || tok == email {
			t.Errorf("no token in the arguments the provider got: %q", args)
		}
		if sys := gjson.GetBytes(body, "messages.0.content").String(); !strings.Contains(sys, tok) {
			t.Errorf("system message not redacted with the same token: %q", sys)
		}
		reply, _ := json.Marshal(map[string]any{
			"id": "c1", "object": "chat.completion",
			"choices": []any{map[string]any{"index": 0, "finish_reason": "tool_calls", "message": map[string]any{
				"role": "assistant", "content": "writing to " + tok,
				"tool_calls": []any{map[string]any{"id": "call_2", "type": "function",
					"function": map[string]any{"name": "mail", "arguments": `{"to": "` + tok + `"}`}}},
			}}},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	defer upstream.Close()
	proxy := newTestServer(t, upstream)

	args, _ := json.Marshal(`{"to": "` + email + `"}`)
	req := `{"model":"glm-4.6","messages":[{"role":"system","content":"owner ` + email + `"},` +
		`{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"mail","arguments":` + string(args) + `}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":"sent"}],"tool_stream":true}`
	resp, err := http.Post(proxy.URL+"/api/paas/v4/chat/completions", "application/json", strings.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if seenPath != "/api/paas/v4/chat/completions" {
		t.Errorf("upstream path = %q", seenPath)
	}
	if got := gjson.GetBytes(body, "choices.0.message.content").String(); got != "writing to "+email {
		t.Errorf("content = %q", got)
	}
	if got := gjson.GetBytes(body, "choices.0.message.tool_calls.0.function.arguments").String(); got != `{"to": "`+email+`"}` {
		t.Errorf("arguments = %q", got)
	}
}

// The Chat Completions walker is strict; the Messages one is not, and
// keeps handling every other path exactly as before.
func TestProxy_ChatCompletions_RoutedByPath(t *testing.T) {
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	proxy := newTestServer(t, upstream)

	body := `{"messages":[{"role":"user","content":"hi"}],"user":"someone"}`
	resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || calls != 0 {
		t.Fatalf("chat request with an unknown field: status %d, upstream calls %d; want it blocked", resp.StatusCode, calls)
	}

	resp, err = http.Post(proxy.URL+"/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || calls != 1 {
		t.Fatalf("messages request: status %d, upstream calls %d; want it forwarded", resp.StatusCode, calls)
	}
}
