package proxyserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// Advice comes in one event, readable or sealed.
func TestAdvice_Streamed(t *testing.T) {
	const real = "DC01.ACMEBANK.COM"
	var last []byte
	var host string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last, _ = io.ReadAll(r.Body)
		if bytes.Contains(bytes.ToLower(last), []byte("acmebank")) {
			t.Errorf("sent %s", last)
		}
		if host == "" {
			host = strings.ToUpper(strings.Fields(gjson.GetBytes(last, "messages.0.content").String())[1])
		}
		w.Header().Set("Content-Type", "text/event-stream")
		frame := func(typ, rest string) {
			_, _ = fmt.Fprintf(w, "event: %s\ndata: {\"type\":\"%s\"%s}\n\n", typ, typ, rest)
		}
		frame("message_start", `,"message":{"id":"m","type":"message","role":"assistant","content":[]}`)
		frame("content_block_start", `,"index":0,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"advisor","input":{}}`)
		frame("content_block_stop", `,"index":0`)
		frame("content_block_start", `,"index":1,"content_block":{"type":"advisor_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"advisor_result","text":"Check `+host+` first.","stop_reason":"end_turn"}}`)
		frame("content_block_stop", `,"index":1`)
		frame("content_block_start", `,"index":2,"content_block":{"type":"advisor_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"advisor_redacted_result","encrypted_content":"EqQB`+host+`=="}}`)
		frame("content_block_stop", `,"index":2`)
		frame("message_stop", "")
	}))
	defer upstream.Close()
	front := newTestServer(t, upstream)
	post := func(v any) string {
		data, _ := json.Marshal(v)
		resp, err := http.Post(front.URL+"/v1/messages", "application/json", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return string(out)
	}
	user := map[string]any{"role": "user", "content": "realm dc01.acmebank.com"}
	reply := post(map[string]any{"model": "m", "max_tokens": 9, "stream": true, "messages": []any{user}})
	if !strings.Contains(reply, "Check "+real+" first.") || !strings.Contains(reply, "EqQB"+host+"==") {
		t.Errorf("the agent got %s", reply)
	}
	post(map[string]any{"model": "m", "max_tokens": 9, "stream": true, "messages": []any{user, map[string]any{"role": "assistant", "content": []any{
		map[string]any{"type": "server_tool_use", "id": "srvtoolu_1", "name": "advisor", "input": map[string]any{}},
		map[string]any{"type": "advisor_tool_result", "tool_use_id": "srvtoolu_1", "content": map[string]any{"type": "advisor_result", "text": "Check " + real + " first.", "stop_reason": "end_turn"}},
		map[string]any{"type": "advisor_tool_result", "tool_use_id": "srvtoolu_2", "content": map[string]any{"type": "advisor_redacted_result", "encrypted_content": "EqQB" + host + "=="}},
	}}, user}})
	c := gjson.GetBytes(last, "messages.1.content")
	if c.Get("1.content.text").String() != "Check "+host+" first." || c.Get("2.content.encrypted_content").String() != "EqQB"+host+"==" {
		t.Errorf("went back as %s", c)
	}
}
