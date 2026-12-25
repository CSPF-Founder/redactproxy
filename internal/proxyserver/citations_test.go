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

// A citation quotes a document with placeholders in it. The user sees the
// values, and the provider gets back what it wrote.
func TestCitations_BothWays(t *testing.T) {
	const web = `{"type":"web_search_result_location","url":"https://en.public-site.org/x","title":"public-site.org","cited_text":"from public-site.org","encrypted_index":"EqQB"}`
	for _, chat := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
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
				doc := fmt.Sprintf(`{"type":"char_location","cited_text":"realm %s","document_index":0,"document_title":"scan of %s","start_char_index":0,"end_char_index":9,"file_id":"file_1"}`, host, host)
				note := fmt.Sprintf(`{"type":"url_citation","url_citation":{"url":"https://%s/x","title":"on %s","start_index":0,"end_index":4}}`, strings.ToLower(host), host)
				var out string
				switch {
				case chat && stream:
					out = `data: {"id":"x","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}` + "\n\n" + `data: {"id":"x","choices":[{"index":0,"delta":{"annotations":[` + note + `]},"finish_reason":null}]}` + "\n\n" + `data: {"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
				case chat:
					out = `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok","annotations":[` + note + `]}}]}`
				case stream:
					frame := func(event, data string) { out += "event: " + event + "\ndata: " + data + "\n\n" }
					frame("message_start", `{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"usage":{"input_tokens":1}}}`)
					frame("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"","citations":[]}}`)
					for _, c := range []string{doc, web} {
						frame("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"citations_delta","citation":`+c+`}}`)
					}
					frame("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`)
					frame("content_block_stop", `{"type":"content_block_stop","index":0}`)
					frame("message_stop", `{"type":"message_stop"}`)
				default:
					out = `{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"ok","citations":[` + doc + `,` + web + `]}],"usage":{"input_tokens":1}}`
				}
				w.Header().Set("Content-Type", map[bool]string{true: "text/event-stream", false: "application/json"}[stream])
				_, _ = io.WriteString(w, out)
			}))
			front := newTestServer(t, upstream)
			path := map[bool]string{true: "/v1/chat/completions", false: "/v1/messages"}[chat]
			post := func(v any) []byte {
				data, _ := json.Marshal(v)
				resp, err := http.Post(front.URL+path, "application/json", bytes.NewReader(data))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				out, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != 200 {
					t.Errorf("%d: %s", resp.StatusCode, out)
				}
				return out
			}
			user := map[string]any{"role": "user", "content": "realm dc01.acmebank.com"}
			reply := string(post(map[string]any{"model": "m", "max_tokens": 9, "stream": stream, "messages": []any{user}}))
			const real = "DC01.ACMEBANK.COM"
			if strings.Contains(strings.ToLower(reply), strings.ToLower(host)) || strings.Count(reply, real) != map[bool]int{true: 1, false: 2}[chat] {
				t.Errorf("chat %v, stream %v: the agent got %s", chat, stream, reply)
			}
			if !chat && !strings.Contains(reply, web) {
				t.Errorf("a web citation was changed: %s", reply)
			}
			back := map[string]any{"role": "assistant", "content": "ok"}
			paths := map[string]string{}
			if chat {
				back["annotations"] = json.RawMessage(`[{"type":"url_citation","url_citation":{"url":"https://dc01.acmebank.com/x","title":"on ` + real + `","start_index":0}}]`)
				paths["messages.1.annotations.0.url_citation.title"] = "on " + host
			} else {
				back["content"] = json.RawMessage(`[{"type":"text","text":"ok","citations":[{"type":"char_location","cited_text":"realm ` + real + `","document_index":0,"document_title":"scan of ` + real + `","file_id":"file_1"},` + web + `]}]`)
				paths["messages.1.content.0.citations.0.cited_text"], paths["messages.1.content.0.citations.0.document_title"] = "realm "+host, "scan of "+host
				paths["messages.1.content.0.citations.0.file_id"] = "file_1"
			}
			post(map[string]any{"model": "m", "max_tokens": 9, "messages": []any{user, back, user}})
			for p, want := range paths {
				if got := gjson.GetBytes(last, p).String(); got != want {
					t.Errorf("chat %v, stream %v: %s went back as %q, want %q", chat, stream, p, got, want)
				}
			}
			if !chat && !strings.Contains(string(last), web) {
				t.Errorf("a web citation went back as %s", last)
			}
			upstream.Close()
		}
	}
}
