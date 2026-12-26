package proxyserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// The model uses the name of an address alone, in a command or in text. The
// agent gets the name, and what the command prints is hidden again.
func TestProxy_EmailNameOnItsOwnComesBackHidden(t *testing.T) {
	user := regexp.MustCompile(`user-[0-9a-f]{12}`)
	for _, stream := range []bool{true, false} {
		for _, typ := range []string{"tool_use", "text"} {
			for _, piece := range []int{1, 7, 500} {
				m := newModel(t)
				m.piece = piece
				m.reply = func(body []byte) []block {
					cmd := "ls /home/" + user.FindString(string(body))
					if typ == "tool_use" {
						cmd = `{"command":"` + cmd + `"}`
					}
					return []block{{typ: typ, text: cmd}}
				}
				p := startProxy(t, m, t.TempDir())
				a := &agent{t: t, stream: stream}
				got, _ := json.Marshal(a.mustSay(p, "mail jroe2@acmebank.com"))
				if !strings.Contains(string(got), "ls /home/jroe2") {
					t.Fatalf("the agent got %s", got)
				}
				a.mustSay(p, "drwx jroe2 jroe2 4096 /home/jroe2")
				if strings.Contains(string(m.body), "jroe2") {
					t.Errorf("stream %v, %s, pieces of %d: sent %s", stream, typ, piece, m.body)
				}
			}
		}
	}
	// Chat Completions.
	var last []byte
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		args := `{"command":"ls /home/` + user.FindString(string(last)) + `"}`
		for i := 0; i < len(args); i += 5 {
			d := map[string]any{"index": 0, "function": map[string]any{"arguments": args[i:min(len(args), i+5)]}}
			if i == 0 {
				d["id"], d["type"], d["function"].(map[string]any)["name"] = "c1", "function", "bash"
			}
			j, _ := json.Marshal(map[string]any{"id": "c", "object": "chat.completion.chunk", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{d}}}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", j)
		}
		_, _ = io.WriteString(w, "data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer up.Close()
	ts := proxyTo(t, up.URL)
	for i, text := range []string{"mail jroe2@acmebank.com", "drwx jroe2 jroe2 4096"} {
		resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"`+text+`"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if i == 0 && !strings.Contains(string(out), "jroe2") {
			t.Errorf("the agent got %s", out)
		}
	}
	if c := gjson.GetBytes(last, "messages.0.content").String(); strings.Contains(c, "jroe2") {
		t.Errorf("chat: sent %q", c)
	}
}
