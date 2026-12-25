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

// reasoning_details, as OpenRouter and others send them: text, a summary,
// and sealed parts, with signatures.
func TestChat_ReasoningDetails(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, size := range []int{1, 7, 1000} {
			var last []byte
			var realm string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				last, _ = io.ReadAll(r.Body)
				if bytes.Contains(bytes.ToLower(last), []byte("acmebank")) {
					t.Errorf("sent %s", last)
				}
				if realm == "" {
					realm = strings.ToUpper(strings.Fields(gjson.GetBytes(last, "messages.0.content").String())[1])
				}
				details := []map[string]any{
					{"type": "reasoning.summary", "summary": "about " + realm, "id": "r0", "format": "x-v1", "index": 0},
					{"type": "reasoning.text", "text": "think of " + realm + " now", "signature": "c2ln" + realm, "id": "r1", "format": "x-v1", "index": 1},
					{"type": "reasoning.encrypted", "data": "ZW5j" + realm, "id": "r2", "format": "x-v1", "index": 2},
				}
				if !stream {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "ok", "reasoning_details": details}}}})
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				chunk := func(delta map[string]any, finish any) {
					data, _ := json.Marshal(map[string]any{"id": "x", "choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}})
					_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
				}
				one := func(d map[string]any) { chunk(map[string]any{"reasoning_details": []any{d}}, nil) }
				for _, d := range details {
					for _, field := range []string{"summary", "text"} {
						s, _ := d[field].(string)
						for i := 0; i < len(s); i += size {
							one(map[string]any{"type": d["type"], field: s[i:min(len(s), i+size)], "index": d["index"], "format": d["format"], "id": d["id"]})
						}
					}
					if d["signature"] != nil {
						one(map[string]any{"type": d["type"], "signature": d["signature"], "index": d["index"]})
					}
					if d["data"] != nil {
						one(d)
					}
				}
				chunk(map[string]any{"content": "ok"}, nil)
				chunk(map[string]any{}, "stop")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}))
			front := newTestServer(t, upstream)
			post := func(v any) []byte {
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
				return out
			}
			user := map[string]any{"role": "user", "content": "realm dc01.acmebank.com"}
			reply := post(map[string]any{"model": "m", "stream": stream, "messages": []any{user}})
			// Put the reply together as an agent does.
			got := map[int64]map[string]string{}
			take := func(item gjson.Result) {
				i := item.Get("index").Int()
				if got[i] == nil {
					got[i] = map[string]string{}
				}
				for _, f := range []string{"summary", "text", "signature", "data"} {
					got[i][f] += item.Get(f).String()
				}
			}
			for _, item := range gjson.GetBytes(reply, "choices.0.message.reasoning_details").Array() {
				take(item)
			}
			for _, line := range strings.Split(string(reply), "\n") {
				if data, ok := strings.CutPrefix(line, "data: "); ok {
					for _, item := range gjson.Get(data, "choices.0.delta.reasoning_details").Array() {
						take(item)
					}
				}
			}
			const host = "DC01.ACMEBANK.COM"
			if got[0]["summary"] != "about "+host || got[1]["text"] != "think of "+host+" now" || got[1]["signature"] != "c2ln"+realm || got[2]["data"] != "ZW5j"+realm {
				t.Errorf("stream %v, %d at a time: the agent got %v", stream, size, got)
			}
			var back []any
			for i, typ := range []string{"reasoning.summary", "reasoning.text", "reasoning.encrypted"} {
				item := map[string]any{"type": typ, "index": i, "format": "x-v1", "id": fmt.Sprintf("r%d", i)}
				for f, v := range got[int64(i)] {
					if v != "" {
						item[f] = v
					}
				}
				back = append(back, item)
			}
			post(map[string]any{"model": "m", "messages": []any{user, map[string]any{"role": "assistant", "content": "ok", "reasoning_details": back}, user}})
			d := gjson.GetBytes(last, "messages.1.reasoning_details")
			for path, want := range map[string]string{"0.summary": "about " + realm, "1.text": "think of " + realm + " now", "1.signature": "c2ln" + realm, "2.data": "ZW5j" + realm, "2.id": "r2"} {
				if d.Get(path).String() != want {
					t.Errorf("stream %v, %d at a time: %s went back as %q, want %q", stream, size, path, d.Get(path), want)
				}
			}
			// Written by hand, with a value in every field that is text.
			post(map[string]any{"model": "m", "messages": []any{user, map[string]any{"role": "assistant", "content": "ok", "reasoning_details": []any{
				map[string]any{"type": "reasoning.text", "text": "new dc02.acmebank.com"}, map[string]any{"type": "reasoning.text", "text": "other dc02.acmebank.com", "signature": "x"}, map[string]any{"type": "reasoning.new", "note": map[string]any{"a": "dc02.acmebank.com"}}}}}})
			upstream.Close()
		}
	}
}

// Parts that take turns, share an index or have none.
func TestChatStream_ReasoningDetailsMixed(t *testing.T) {
	const real = "dc01.acmebank.com"
	for name, items := range map[string]func(tok string) []string{
		"in turns": func(tok string) []string {
			return []string{`{"type":"reasoning.text","index":0,"text":"see ` + tok[:9] + `"}`, `{"type":"reasoning.text","index":1,"text":"and ` + tok[:12] + `"}`, `{"type":"reasoning.text","index":0,"text":"` + tok[9:] + ` ok"}`, `{"type":"reasoning.text","index":1,"text":"` + tok[12:] + ` too"}`}
		},
		"one index": func(tok string) []string {
			return []string{`{"type":"reasoning.summary","index":0,"summary":"on ` + tok + `"}`, `{"type":"reasoning.text","index":0,"text":"at ` + tok + `"}`}
		},
		"no index": func(tok string) []string {
			return []string{`{"type":"reasoning.summary","summary":"on ` + tok + `"}`, `{"type":"reasoning.text","text":"at ` + tok[:8] + `"}`, `{"type":"reasoning.text","text":"` + tok[8:] + `"}`}
		},
	} {
		_, got := chatStreamCase(t, real, func(tok string) []string {
			var frames []string
			for _, it := range items(tok) {
				frames = append(frames, chatFrame(`{"reasoning_details":[`+it+`]}`, ""))
			}
			return append(frames, chatFrame(`{"content":"ok"}`, ""), chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
		})
		text := map[string]string{}
		for _, f := range got {
			if strings.Contains(f, `"index":null`) {
				t.Errorf("%s: %s", name, f)
			}
			for _, it := range gjson.Get(f, "choices.0.delta.reasoning_details").Array() {
				for _, k := range []string{"text", "summary"} {
					text[k+it.Get("index").String()] += it.Get(k).String()
				}
			}
		}
		want := map[string]map[string]string{
			"in turns":  {"text0": "see " + real + " ok", "text1": "and " + real + " too"},
			"one index": {"summary0": "on " + real, "text0": "at " + real},
			"no index":  {"summary": "on " + real, "text": "at " + real},
		}[name]
		for k, w := range want {
			if text[k] != w {
				t.Errorf("%s: %s is %q, want %q", name, k, text[k], w)
			}
		}
	}
}
