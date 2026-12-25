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

// chatContent puts an answer together from its chunks, whose content is a
// string or a list of parts, as Mistral's reasoning models send it.
func chatContent(t *testing.T, frames []string) (thinking, text string) {
	t.Helper()
	for _, f := range frames {
		if f == "[DONE]" {
			continue
		}
		if !gjson.Valid(f) {
			t.Fatalf("no JSON: %s", f)
		}
		c := gjson.Get(f, "choices.0.delta.content")
		if c.Type == gjson.String {
			text += c.String()
		}
		if !c.IsArray() {
			continue
		}
		for _, p := range c.Array() {
			switch p.Get("type").String() {
			case "thinking":
				if text != "" {
					t.Errorf("thinking after the answer began: %s", f)
				}
				if th := p.Get("thinking"); th.IsArray() {
					for _, inner := range th.Array() {
						thinking += inner.Get("text").String()
					}
				} else {
					thinking += th.String()
				}
			case "text":
				text += p.Get("text").String()
			}
		}
	}
	return thinking, text
}

func TestChatStream_ContentAsAList(t *testing.T) {
	const real = "dc01.acmebank.com"
	for _, thinking := range []string{"see % now", "at the end %", "%", "none"} {
		for _, answer := range []string{"it is %, yes", "%", "ends with %", `line\n%`} {
			for _, always := range []bool{false, true} { // a list in every chunk
				for _, size := range []int{1, 5, 1000} {
					for first := 0; first < 12; first++ { // of the answer, in the list
						var want [2]string
						_, got := chatStreamCase(t, real, func(tok string) []string {
							th, an := strings.Replace(thinking, "%", tok, 1), strings.Replace(answer, "%", tok, 1)
							want = [2]string{strings.Replace(thinking, "%", real, 1), strings.Replace(answer, "%", real, 1)}
							think := func(s string) string {
								return `{"type":"thinking","thinking":[{"type":"text","text":` + jsonStr(s) + `}]}`
							}
							text := func(s string) string { return `{"type":"text","text":` + jsonStr(s) + `}` }
							parts := splitEvery(th, size)
							frames := []string{chatFrame(`{"role":"assistant","content":""}`, "")}
							for _, p := range parts[:len(parts)-1] {
								frames = append(frames, chatFrame(`{"content":[`+think(p)+`]}`, ""))
							}
							n := min(first, len(an))
							frames = append(frames, chatFrame(`{"content":[`+think(parts[len(parts)-1])+`,`+text(an[:n])+`]}`, ""))
							if n < len(an) {
								for _, p := range splitEvery(an[n:], size) {
									c := jsonStr(p)
									if always {
										c = "[" + text(p) + "]"
									}
									frames = append(frames, chatFrame(`{"content":`+c+`}`, ""))
								}
							}
							return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
						})
						if th, an := chatContent(t, got); th != want[0] || an != want[1] {
							t.Fatalf("%d at a time, %d first, lists %v: got %q and %q, want %q", size, first, always, th, an, want)
						}
					}
				}
			}
		}
	}
}

// Thinking that a tool call follows, and a stream that is cut off.
func TestChatStream_ContentListThenOther(t *testing.T) {
	const real = "dc01.acmebank.com"
	for name, after := range map[string][]string{
		"tool call": {chatFrame(`{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"x","arguments":"{}"}}]}`, ""), chatFrame(`{}`, "tool_calls"), "data: [DONE]\n\n"},
		"finish":    {chatFrame(`{"content":[{"type":"text","text":" ok"}]}`, "stop"), "data: [DONE]\n\n"},
		"cut off":   {},
	} {
		_, got := chatStreamCase(t, real, func(tok string) []string {
			return append([]string{chatFrame(`{"content":[{"type":"thinking","thinking":[{"type":"text","text":"on `+tok+`"}]}]}`, "")}, after...)
		})
		if th, _ := chatContent(t, got); th != "on "+real {
			t.Errorf("%s: %q from %q", name, th, got)
		}
	}
}

// The reply goes back in the next request, with the thinking part in it.
func TestChat_ThinkingPartInHistory(t *testing.T) {
	const real = "DC01.ACMEBANK.COM"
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
			content := `[{"type":"thinking","thinking":[{"type":"text","text":"about ` + host + `"}]},{"type":"text","text":"on ` + host + `"}]`
			if stream {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, `data: {"id":"x","choices":[{"index":0,"delta":{"content":%s},"finish_reason":null}]}`+"\n\n", content)
				_, _ = io.WriteString(w, `data: {"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, content)
		}))
		front := newTestServer(t, upstream)
		post := func(v any) string {
			data, _ := json.Marshal(v)
			resp, err := http.Post(front.URL+"/v1/chat/completions", "application/json", bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			out, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 {
				t.Errorf("%d: %s", resp.StatusCode, out)
			}
			return string(out)
		}
		user := map[string]any{"role": "user", "content": "realm dc01.acmebank.com"}
		if out := post(map[string]any{"model": "m", "stream": stream, "messages": []any{user}}); strings.Count(out, real) != 2 || strings.Contains(out, host) {
			t.Errorf("stream %v: the agent got %s", stream, out)
		}
		back := json.RawMessage(`[{"type":"thinking","thinking":[{"type":"text","text":"about ` + real + `"}],"closed":true},{"type":"text","text":"on ` + real + `"}]`)
		post(map[string]any{"model": "m", "messages": []any{user, map[string]any{"role": "assistant", "content": back}, user}})
		c := gjson.GetBytes(last, "messages.1.content")
		if c.Get("0.thinking.0.text").String() != "about "+host || c.Get("1.text").String() != "on "+host {
			t.Errorf("stream %v: went back as %s", stream, c)
		}
		// As a string, in another role, and with a value of its own.
		post(map[string]any{"model": "m", "messages": []any{map[string]any{"role": "user", "content": json.RawMessage(`[{"type":"thinking","thinking":"on dc07.acmebank.com"},{"type":"thinking","thinking":[{"type":"text","text":"on dc08.acmebank.com"}]}]`)}}})
		upstream.Close()
	}
}
