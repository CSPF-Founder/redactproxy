package proxyserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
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

	body := `{"messages":[{"role":"user","content":"hi"}],"metadata":{"k":"v"}}`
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

// chatStreamCase runs frames (built once the engine has minted tok for
// email) through a Chat Completions stream and returns the client's view:
// each data frame's raw payload, in order.
func chatStreamCase(t *testing.T, email string, frames func(tok string) []string) (tok string, got []string) {
	t.Helper()
	var send []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, f := range send {
			_, _ = io.WriteString(w, f)
			w.(http.Flusher).Flush()
		}
	}))
	defer upstream.Close()
	proxy, _, engine := newTestServerWithDebug(t, upstream, debuglog.Off)
	tok, err := engine.Tokenize(email)
	if err != nil || tok == email {
		t.Fatalf("no token for %q: %q, %v", email, tok, err)
	}
	send = frames(tok)

	resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, line := range strings.Split(string(body), "\n") {
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			got = append(got, d)
		}
	}
	return tok, got
}

// chatFrame is one upstream chunk carrying delta for choice 0.
func chatFrame(delta string, finish string) string {
	f := "null"
	if finish != "" {
		f = `"` + finish + `"`
	}
	return `data: {"id":"c1","object":"chat.completion.chunk","created":1765500000,"model":"m","choices":[{"index":0,"delta":` + delta + `,"finish_reason":` + f + `}]}` + "\n\n"
}

// splitEvery cuts s into pieces of n bytes, the way a provider can cut a
// token across chunks.
func splitEvery(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }

// reassemble rebuilds what a client accumulates from the chunks: the text
// per field and each tool call's id, name and arguments.
func reassemble(t *testing.T, frames []string) (text map[string]string, calls map[int64][3]string, finish string) {
	t.Helper()
	text = map[string]string{}
	calls = map[int64][3]string{}
	for _, f := range frames {
		if f == "[DONE]" {
			continue
		}
		if !gjson.Valid(f) {
			t.Fatalf("client got invalid JSON: %s", f)
		}
		gjson.Get(f, "choices").ForEach(func(_, ch gjson.Result) bool {
			for _, k := range []string{"content", "reasoning_content"} {
				text[k] += ch.Get("delta." + k).String()
			}
			ch.Get("delta.tool_calls").ForEach(func(_, tc gjson.Result) bool {
				i := tc.Get("index").Int()
				c := calls[i]
				if id := tc.Get("id").String(); id != "" {
					c[0] = id
				}
				c[1] += tc.Get("function.name").String()
				c[2] += tc.Get("function.arguments").String()
				calls[i] = c
				return true
			})
			if r := ch.Get("finish_reason").String(); r != "" {
				finish = r
			}
			return true
		})
	}
	return text, calls, finish
}

func TestProxy_ChatStream_TextSplitAcrossTinyChunksIsRestored(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		frames := []string{chatFrame(`{"role":"assistant","content":""}`, "")}
		for _, p := range splitEvery("thinking about "+tok+" now", 3) {
			frames = append(frames, chatFrame(`{"reasoning_content":`+jsonStr(p)+`}`, ""))
		}
		for _, p := range splitEvery("mail "+tok+", done", 2) {
			frames = append(frames, chatFrame(`{"content":`+jsonStr(p)+`}`, ""))
		}
		frames = append(frames, chatFrame(`{}`, "stop"),
			`data: {"id":"c1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":3}}`+"\n\n",
			"data: [DONE]\n\n")
		return frames
	})
	text, _, finish := reassemble(t, got)
	if text["content"] != "mail "+email+", done" {
		t.Errorf("content = %q", text["content"])
	}
	if text["reasoning_content"] != "thinking about "+email+" now" {
		t.Errorf("reasoning = %q", text["reasoning_content"])
	}
	if finish != "stop" {
		t.Errorf("finish_reason = %q", finish)
	}
	if last := got[len(got)-1]; last != "[DONE]" {
		t.Errorf("last frame = %q", last)
	}
	if !strings.Contains(got[len(got)-2], `"usage":{"prompt_tokens":3}`) {
		t.Errorf("usage chunk not forwarded as sent: %s", got[len(got)-2])
	}
}

func TestProxy_ChatStream_ToolArgumentsHeldAndRestoredWhole(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		frames := []string{
			chatFrame(`{"role":"assistant","content":null,"tool_calls":[{"index":0,"id":"call_9","type":"function","function":{"name":"mail","arguments":""}}]}`, ""),
		}
		for _, p := range splitEvery(`{"to": "`+tok+`", "path": "C:\\tmp"}`, 4) {
			frames = append(frames, chatFrame(`{"tool_calls":[{"index":0,"function":{"arguments":`+jsonStr(p)+`}}]}`, ""))
		}
		return append(frames, chatFrame(`{}`, "tool_calls"), "data: [DONE]\n\n")
	})
	_, calls, finish := reassemble(t, got)
	c := calls[0]
	if c[0] != "call_9" || c[1] != "mail" {
		t.Errorf("tool call header = %q %q", c[0], c[1])
	}
	if want := `{"to": "` + email + `", "path": "C:\\tmp"}`; c[2] != want {
		t.Errorf("arguments = %s\nwant %s", c[2], want)
	}
	if finish != "tool_calls" {
		t.Errorf("finish_reason = %q", finish)
	}
	// No partial argument fragment reaches the client before the finish.
	for _, f := range got[:len(got)-2] {
		if a := gjson.Get(f, "choices.0.delta.tool_calls.0.function.arguments").String(); a != "" {
			t.Errorf("argument fragment sent before the call finished: %s", f)
		}
	}
}

// A custom tool call's input, plain text split across chunks, is held and
// restored whole like a function call's arguments (found in review).
func TestProxy_ChatStream_CustomToolInputRestored(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		frames := []string{
			chatFrame(`{"role":"assistant","tool_calls":[{"index":0,"id":"c1","type":"custom","custom":{"name":"shell","input":""}}]}`, ""),
		}
		for _, p := range splitEvery("mail "+tok+" now", 5) {
			frames = append(frames, chatFrame(`{"tool_calls":[{"index":0,"custom":{"input":`+jsonStr(p)+`}}]}`, ""))
		}
		return append(frames, chatFrame(`{}`, "tool_calls"), "data: [DONE]\n\n")
	})
	var input string
	for _, f := range got {
		gjson.Get(f, "choices.0.delta.tool_calls").ForEach(func(_, c gjson.Result) bool {
			input += c.Get("custom.input").String()
			return true
		})
	}
	if input != "mail "+email+" now" {
		t.Errorf("custom input = %q", input)
	}
}

func TestProxy_ChatStream_CutOffStreamFlushesHeldText(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		return []string{
			chatFrame(`{"content":"to `+tok[:5]+`"}`, ""),
			chatFrame(`{"content":`+jsonStr(tok[5:])+`}`, ""),
			chatFrame(`{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"n","arguments":"{\"a\":"}}]}`, ""),
		}
	})
	text, calls, _ := reassemble(t, got)
	if text["content"] != "to "+email {
		t.Errorf("content = %q", text["content"])
	}
	if calls[0][2] != `{"a":` {
		t.Errorf("held arguments not flushed as they were: %q", calls[0][2])
	}
}

func TestProxy_ChatStream_UnparsableFrameForwarded(t *testing.T) {
	_, got := chatStreamCase(t, "jane.roe@acmecorp-fixture.com", func(string) []string {
		return []string{"data: not json\n\n", "data: [DONE]\n\n"}
	})
	if len(got) != 2 || got[0] != "not json" {
		t.Errorf("got %q", got)
	}
}

// Reasoning held at its end goes out before the answer starts, not at the
// finish; the same for answer text before a tool call.
func TestProxy_ChatStream_HeldTextReleasedWhenTheFieldChanges(t *testing.T) {
	_, got := chatStreamCase(t, "jane.roe@acmecorp-fixture.com", func(string) []string {
		return []string{
			chatFrame(`{"reasoning_content":"so the answer is 42."}`, ""),
			chatFrame(`{"content":"Answer:"}`, ""),
			chatFrame(`{"content":" 42."}`, ""),
			chatFrame(`{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"n","arguments":"{}"}}]}`, ""),
			chatFrame(`{}`, "tool_calls"),
			"data: [DONE]\n\n",
		}
	})
	var order []string
	for _, f := range got {
		gjson.Get(f, "choices.0.delta").ForEach(func(k, v gjson.Result) bool {
			if (k.String() == "reasoning_content" || k.String() == "content") && v.String() != "" {
				order = append(order, k.String()+"="+v.String())
			}
			if k.String() == "tool_calls" && v.Get("0.id").String() == "c" {
				order = append(order, "tool_call")
			}
			return true
		})
	}
	joined := strings.Join(order, " | ")
	want := "reasoning_content=so the answer is | reasoning_content=42. | content=Answer: | content= | content=42. | tool_call"
	if !strings.Contains(joined, "reasoning_content=42.") || strings.Index(joined, "reasoning_content=42.") > strings.Index(joined, "content=Answer:") {
		t.Errorf("reasoning tail out of order:\n%s\n(roughly want %s)", joined, want)
	}
	if strings.Index(joined, "content=42.") > strings.Index(joined, "tool_call") {
		t.Errorf("answer tail after the tool call:\n%s", joined)
	}
}

// An empty finish_reason is not a finish: a token split across two such
// chunks is still restored.
func TestProxy_ChatStream_EmptyFinishReasonIsNotAFinish(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	empty := func(delta string) string {
		return strings.Replace(chatFrame(delta, ""), `"finish_reason":null`, `"finish_reason":""`, 1)
	}
	_, got := chatStreamCase(t, email, func(tok string) []string {
		frames := []string{}
		for _, p := range splitEvery("to "+tok+" ok!", 3) {
			frames = append(frames, empty(`{"content":`+jsonStr(p)+`}`))
		}
		return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
	})
	if text, _, _ := reassemble(t, got); text["content"] != "to "+email+" ok!" {
		t.Errorf("content = %q", text["content"])
	}
}

// Tool calls without an index (sent whole, one per delta) are restored in
// place and kept apart.
func TestProxy_ChatStream_ToolCallsWithoutIndex(t *testing.T) {
	const email = "jane.roe@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		return []string{
			chatFrame(`{"tool_calls":[{"id":"a","type":"function","function":{"name":"n","arguments":`+jsonStr(`{"to":"`+tok+`"}`)+`}}]}`, ""),
			chatFrame(`{"tool_calls":[{"id":"b","type":"function","function":{"name":"n","arguments":"{\"b\":2}"}}]}`, ""),
			chatFrame(`{}`, "tool_calls"),
			"data: [DONE]\n\n",
		}
	})
	var args []string
	for _, f := range got {
		gjson.Get(f, "choices.0.delta.tool_calls").ForEach(func(_, tc gjson.Result) bool {
			args = append(args, tc.Get("id").String()+" "+tc.Get("function.arguments").String())
			return true
		})
	}
	want := []string{`a {"to":"` + email + `"}`, `b {"b":2}`}
	if strings.Join(args, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q, want %q", args, want)
	}
}

// Arguments past the size cap reach the client exactly as the provider
// sent them, with nothing held back lost.
func TestProxy_ChatStream_OversizedArgumentsForwardedWhole(t *testing.T) {
	const limit = 512
	args := `{"pad":"` + strings.Repeat("x", 4*limit) + `","end":1}`
	frames := []string{chatFrame(`{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"n","arguments":""}}]}`, "")}
	for _, p := range splitEvery(args, 64) {
		frames = append(frames, chatFrame(`{"tool_calls":[{"index":0,"function":{"arguments":`+jsonStr(p)+`}}]}`, ""))
	}
	frames = append(frames, chatFrame(`{}`, "tool_calls"), "data: [DONE]\n\n")
	upstream := sseUpstream(t, frames)
	defer upstream.Close()

	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	ts := httptest.NewServer(New(Config{Upstream: upstreamURL, Engine: redact.New(store, redact.DefaultDetectors()...), MaxBodyBytes: limit}))
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var got []string
	for _, line := range strings.Split(string(body), "\n") {
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			got = append(got, d)
		}
	}
	if _, calls, _ := reassemble(t, got); calls[0][2] != args {
		t.Errorf("arguments lost bytes: got %d bytes, want %d", len(calls[0][2]), len(args))
	}
}

// With attachments blocked, a request carrying a PDF never reaches the
// provider, on either API; the setting can change while running.
func TestProxy_BlockAttachments(t *testing.T) {
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	srv := New(Config{Upstream: upstreamURL, Engine: redact.New(store, redact.DefaultDetectors()...)})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	cases := map[string]string{
		"/v1/messages":         `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}]}]}`,
		"/v1/chat/completions": `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}]}]}`,
	}
	images := map[string]string{
		"/v1/messages":         `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw=="}}]}]}`,
		"/v1/chat/completions": `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw=="}}]}]}`,
	}
	post := func(path, body string) int {
		resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for path, body := range cases {
		if code := post(path, body); code != http.StatusOK {
			t.Errorf("%s allowed by default: status %d", path, code)
		}
	}
	srv.SetBlockAttachments(true)
	before := calls
	for path, body := range cases {
		if code := post(path, body); code != http.StatusBadRequest {
			t.Errorf("%s with attachments blocked: status %d, want 400", path, code)
		}
	}
	if calls != before {
		t.Errorf("a blocked request reached the provider")
	}
	for path, body := range images {
		if code := post(path, body); code != http.StatusOK {
			t.Errorf("%s image with only attachments blocked: status %d", path, code)
		}
	}
	srv.SetBlockImages(true)
	before = calls
	for path, body := range images {
		if code := post(path, body); code != http.StatusBadRequest {
			t.Errorf("%s image with images blocked: status %d, want 400", path, code)
		}
	}
	if calls != before {
		t.Errorf("a blocked image request reached the provider")
	}
}

func TestWalkedAPI(t *testing.T) {
	type route struct{ chat, known bool }
	for path, want := range map[string]route{
		"/v1/chat/completions":                    {true, true},
		"/api/coding/paas/v4/chat/completions":    {true, true},
		"/v1/messages":                            {false, true},
		"/v1/messages/":                           {false, true},
		"/api/anthropic/v1/messages":              {false, true},
		"/v1/messages/count_tokens":               {false, true},
		"/v1/messages/batches":                    {false, true},
		"/v1/messages/batches/msgbatch_1/results": {false, false},
		"/v1/threads/t_1/messages":                {false, false},
		"/v1/complete":                            {false, false},
		"/v1/Chat/Completions":                    {false, false},
		"/v1/models":                              {false, false},
		"/api/hello":                              {false, false},
	} {
		if chat, known := walkedAPI(path); (route{chat, known}) != want {
			t.Errorf("walkedAPI(%q) = %v, %v; want %v", path, chat, known, want)
		}
	}
}

func TestUnwalkedOpenAIAPI(t *testing.T) {
	for path, want := range map[string]string{
		"/v1/responses":                 "Responses",
		"/v1/responses/input_tokens":    "Responses",
		"/v1/responses/resp_1/cancel":   "Responses",
		"/v1/completions":               "legacy Completions",
		"/completions":                  "legacy Completions",
		"/v1/embeddings":                "Embeddings",
		"/v1/chat/completions":          "",
		"/api/paas/v4/chat/completions": "",
		"/v1/messages":                  "",
		"/v1/messages/count_tokens":     "",
		"/v1/messages/batches":          "",
		"/v1/models":                    "",
		"/v1/completions/extra":         "",
	} {
		if got := unwalkedOpenAIAPI(path); got != want {
			t.Errorf("unwalkedOpenAIAPI(%q) = %q, want %q", path, got, want)
		}
	}
}

// A Responses API body is refused, not forwarded through the Messages
// walker unredacted; a body-less GET on another path still goes through.
func TestProxy_UnwalkedOpenAIPathsBlocked(t *testing.T) {
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	proxy := newTestServer(t, upstream)

	// The OpenAI APIs named in the refusal, and any other path with a
	// body: endpoints whose fields no walker knows (moderations, images,
	// threads, Anthropic's legacy /v1/complete), and chat paths spelled
	// differently from the provider's own routing.
	for _, path := range []string{"/v1/responses", "/v1/completions", "/v1/embeddings",
		"/v1/moderations", "/v1/images/generations", "/v1/threads/t_1/messages", "/v1/complete",
		"/v1/Chat/Completions", "/v2/chat", "/messages", "/v1/files"} {
		resp, err := http.Post(proxy.URL+path, "application/json", strings.NewReader(`{"input":"scan 10.1.2.3 at jane@acmecorp-fixture.com"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", path, resp.StatusCode)
		}
	}
	if calls != 0 {
		t.Fatalf("a blocked body reached the provider (%d calls)", calls)
	}
	resp, err := http.Get(proxy.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || calls != 1 {
		t.Errorf("GET /v1/models: status %d, calls %d; want it forwarded", resp.StatusCode, calls)
	}
}

// TestProxy_ChatStream_EndsAtDone: the relay must finish at [DONE] even
// when the upstream keeps the connection open after it, instead of waiting
// for an end of body that a client like OpenCode, which hangs up on [DONE],
// never waits for.
func TestProxy_ChatStream_EndsAtDone(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, chatFrame(`{"content":"hello"}`, "stop"))
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		w.(http.Flusher).Flush()
		select { // hold the connection open after [DONE]
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer close(release)
	proxy, _, _ := newTestServerWithDebug(t, upstream, debuglog.Off)

	done := make(chan []byte, 1)
	go func() {
		resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
			strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`))
		if err != nil {
			done <- nil
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		done <- b
	}()
	select {
	case b := <-done:
		if !strings.Contains(string(b), "[DONE]") || !strings.Contains(string(b), "hello") {
			t.Fatalf("stream incomplete: %q", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy kept the stream open after [DONE]")
	}
}

// The client is told why a request was blocked when the reason names only
// the body's structure; an error that may quote a value stays generic.
func TestBlockedRequestReason(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a blocked request reached the provider")
	}))
	defer upstream.Close()
	proxy := newTestServer(t, upstream)
	for body, want := range map[string]string{
		`{"model":"m","messages":[{"role":"user","content":"x"}],"stramz":"x"}`: `unrecognized top-level field \"stramz\"`,
		`{"model":"m","messages":[],"model":"n"}`:                               `duplicate JSON key \"model\"`,
	} {
		resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(got), want) {
			t.Errorf("status %d, body %s; want 400 naming %s", resp.StatusCode, got, want)
		}
	}

	for err, want := range map[error]string{
		fmt.Errorf("mint: %w (512 networks)", tokenstore.ErrIPv4Exhausted): "--extended-ipv4-pool",
		fmt.Errorf("tokenize %q: disk full", "jane@acmecorp-fixture.com"):  "redaction failed",
	} {
		status, _, msg := blockedRequestReason(err)
		if status != http.StatusBadGateway || !strings.Contains(msg, want) || strings.Contains(msg, "jane") {
			t.Errorf("%v: status %d msg %q", err, status, msg)
		}
	}
}
