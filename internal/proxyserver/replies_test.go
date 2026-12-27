package proxyserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
	"github.com/tidwall/gjson"
)

// block is a content block of a reply as the model writes it.
type block struct {
	typ, text, signature string // typ "tool_use": text is the input
	cutOff               bool   // the stream breaks off before the signature
}

// model is a provider that plays the replies it is given and keeps the
// last request, which must never hold a real value.
type model struct {
	t      *testing.T
	secret []string

	mu     sync.Mutex
	reply  func(body []byte) []block
	piece  int // characters per delta
	body   []byte
	server *httptest.Server
}

func newModel(t *testing.T, secret ...string) *model {
	m := &model{t: t, secret: secret, piece: 7}
	m.server = httptest.NewServer(m)
	t.Cleanup(m.server.Close)
	return m
}

func (m *model) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.body = body
	blocks, piece := m.reply(body), m.piece
	m.mu.Unlock()
	for _, s := range m.secret {
		if bytes.Contains(body, []byte(s)) {
			m.t.Errorf("%s was sent: %s", s, body)
		}
	}
	if !gjson.GetBytes(body, "stream").Bool() {
		w.Header().Set("Content-Type", "application/json")
		var content []map[string]any
		for _, b := range blocks {
			c := map[string]any{"type": b.typ}
			switch b.typ {
			case "tool_use":
				c["id"], c["name"], c["input"] = "t1", "Bash", json.RawMessage(b.text)
			case "thinking":
				c["signature"] = b.signature
				fallthrough
			default:
				c[b.typ] = b.text
			}
			content = append(content, c)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "message", "role": "assistant", "content": content})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(v map[string]any) {
		data, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", v["type"], data)
		w.(http.Flusher).Flush()
	}
	delta := func(i int, typ, field, v string) {
		send(map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": typ, field: v}})
	}
	send(map[string]any{"type": "message_start", "message": map[string]any{"role": "assistant"}})
	for i, b := range blocks {
		start := map[string]any{"type": b.typ}
		typ, field := b.typ+"_delta", b.typ
		if b.typ == "tool_use" {
			start["id"], start["name"], start["input"] = "t1", "Bash", map[string]any{}
			typ, field = "input_json_delta", "partial_json"
		} else {
			start[b.typ] = ""
		}
		send(map[string]any{"type": "content_block_start", "index": i, "content_block": start})
		for text := []rune(b.text); len(text) > 0; {
			n := min(piece, len(text))
			delta(i, typ, field, string(text[:n]))
			text = text[n:]
		}
		if b.cutOff {
			panic(http.ErrAbortHandler)
		}
		if b.signature != "" {
			delta(i, "signature_delta", "signature", b.signature)
		}
		send(map[string]any{"type": "content_block_stop", "index": i})
	}
	send(map[string]any{"type": "message_stop"})
}

// thinkingSent returns the thinking texts in the last request.
func (m *model) thinkingSent() (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	gjson.GetBytes(m.body, "messages").ForEach(func(_, msg gjson.Result) bool {
		msg.Get("content").ForEach(func(_, b gjson.Result) bool {
			if b.Get("type").String() == "thinking" {
				out = append(out, b.Get("thinking").String())
			}
			return true
		})
		return true
	})
	return out
}

// proxyFor runs the proxy on the store at dir.
type proxyFor struct {
	store  *tokenstore.Store
	engine *redact.Engine
	url    string
	log    *bytes.Buffer
	close  func()
}

func startProxy(t *testing.T, m *model, dir string) *proxyFor {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	to, err := url.Parse(m.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxyFor{store: store, engine: redact.New(store, redact.DefaultDetectors()...), log: &bytes.Buffer{}}
	front := httptest.NewServer(New(Config{Upstream: to, Engine: p.engine, Logger: slog.New(slog.NewTextHandler(p.log, nil))}))
	p.url = front.URL
	p.close = sync.OnceFunc(func() { front.Close(); _ = store.Close() })
	t.Cleanup(p.close)
	return p
}

// agent keeps a conversation, as Claude Code does.
type agent struct {
	t        *testing.T
	stream   bool
	messages []map[string]any
}

// say sends text with the history, adds the reply to it and returns its
// blocks. err is a reply that did not end properly.
func (a *agent) say(p *proxyFor, text string) (blocks []map[string]any, err error) {
	a.t.Helper()
	a.messages = append(a.messages, map[string]any{"role": "user", "content": text})
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"model": "m", "stream": a.stream, "messages": a.messages}); err != nil {
		a.t.Fatal(err)
	}
	resp, err := http.Post(p.url+"/v1/messages", "application/json", &body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, data)
	}
	if !a.stream {
		for _, b := range gjson.GetBytes(data, "content").Array() {
			blocks = append(blocks, b.Value().(map[string]any))
		}
	}
	for line := range strings.Lines(string(data)) {
		line, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		e := gjson.Parse(line)
		switch e.Get("type").String() {
		case "content_block_start":
			b := e.Get("content_block").Value().(map[string]any)
			if b["type"] == "tool_use" {
				b["input"] = ""
			}
			blocks = append(blocks, b)
		case "content_block_delta":
			b, d := blocks[e.Get("index").Int()], e.Get("delta")
			field := strings.TrimSuffix(d.Get("type").String(), "_delta")
			from := field
			if field == "input_json" {
				field, from = "input", "partial_json"
			}
			old, _ := b[field].(string)
			b[field] = old + d.Get(from).String()
		case "error":
			err = fmt.Errorf("%s", e.Get("error.message").String())
		}
	}
	for _, b := range blocks {
		if in, ok := b["input"].(string); ok {
			b["input"] = json.RawMessage(in)
		}
	}
	a.messages = append(a.messages, map[string]any{"role": "assistant", "content": blocks})
	return blocks, err
}

func (a *agent) mustSay(p *proxyFor, text string) []map[string]any {
	a.t.Helper()
	blocks, err := a.say(p, text)
	if err != nil {
		a.t.Fatal(err)
	}
	return blocks
}

const replySecrets = "log in to db01.acmebank.com (10.20.30.9) with password=Harbor#Lamp42"

func TestThinking_RestoredAndSentBackAsWritten(t *testing.T) {
	m := newModel(t, "acmebank", "10.20.30", "Harbor#Lamp42")
	var wrote []string
	m.reply = func(body []byte) []block {
		if len(wrote) == 0 {
			seen := gjson.GetBytes(body, "messages.0.content").String()
			host := strings.Fields(seen)[3]
			wrote = []string{"The user wants " + seen + ". I will try \"" + strings.ToUpper(host) + "\" too.\nÜber " + host, "Now the second note: " + host, "no names here"}
		}
		return []block{{typ: "thinking", text: wrote[0], signature: "sigA"}, {typ: "text", text: "Let me look."}, {typ: "thinking", text: wrote[1], signature: "sigB"},
			{typ: "thinking", text: wrote[2], signature: "sigC"}, {typ: "thinking", text: "", signature: "sigD"}}
	}
	for _, stream := range []bool{true, false} {
		for piece := 1; piece < 60; piece++ {
			if !stream && piece > 1 {
				break
			}
			m.piece = piece
			wrote = nil
			dir := t.TempDir()
			p := startProxy(t, m, dir)
			a := &agent{t: t, stream: stream}
			got := a.mustSay(p, replySecrets)
			if s := fmt.Sprint(got[0]["thinking"], got[2]["thinking"]); strings.Contains(s, "tok") || !strings.Contains(s, "db01.acmebank.com") || !strings.Contains(s, "Harbor#Lamp42") {
				t.Fatalf("stream %v, piece %d: the agent got %q", stream, piece, s)
			}
			if got[0]["signature"] != "sigA" || got[2]["signature"] != "sigB" || got[4]["signature"] != "sigD" {
				t.Fatalf("signatures: %v", got)
			}
			if piece%2 == 0 { // the proxy restarts, the agent resumes
				p.close()
				p = startProxy(t, m, dir)
			}
			a.mustSay(p, "go on")
			if sent := m.thinkingSent(); len(sent) != 4 || sent[0] != wrote[0] || sent[1] != wrote[1] || sent[2] != wrote[2] || sent[3] != "" {
				t.Fatalf("stream %v, piece %d: sent back\n%q, wrote\n%q", stream, piece, sent, wrote)
			}
			if strings.Contains(p.log.String(), "without its text") {
				t.Errorf("a warning without cause: %s", p.log)
			}
			p.close()
		}
	}
}

// What the proxy does not know, or may not send, goes without its text.
func TestThinking_NeverSendsAValue(t *testing.T) {
	m := newModel(t, "acmebank", "Harbor#Lamp42")
	m.reply = func([]byte) []block { return []block{{typ: "text", text: "ok"}} }
	p := startProxy(t, m, t.TempDir())
	history := func(sig any, text string) *agent {
		b := map[string]any{"type": "thinking", "thinking": text}
		if sig != nil {
			b["signature"] = sig
		}
		return &agent{t: t, messages: []map[string]any{{"role": "user", "content": replySecrets}, {"role": "assistant", "content": []any{b, map[string]any{"type": "text", "text": "x"}}}}}
	}
	for _, tt := range []struct {
		sig        any
		text, want string
	}{
		{"unknown", "the host is db01.acmebank.com", ""},
		{"unknown", "the pass is Harbor#Lamp42", ""},
		{"unknown", "nothing here", "nothing here"},
		{"unknown", "", ""},
	} {
		history(tt.sig, tt.text).mustSay(p, "go on")
		if sent := m.thinkingSent(); len(sent) != 1 || sent[0] != tt.want {
			t.Errorf("signature %v, %q: sent %q", tt.sig, tt.text, sent)
		}
		if tt.sig != nil && gjson.GetBytes(m.body, "messages.1.content.0.signature").String() != tt.sig {
			t.Errorf("the signature changed: %s", m.body)
		}
	}
	// Without a signature it is text.
	for _, sig := range []any{nil, ""} {
		history(sig, "the host is db01.acmebank.com, really").mustSay(p, "go on")
		if sent := m.thinkingSent(); !strings.HasPrefix(sent[0], "the host is db01.tok") || !strings.HasSuffix(sent[0], ".com, really") {
			t.Errorf("sent %q", sent)
		}
	}
	if n := strings.Count(p.log.String(), "without its text"); n != 1 {
		t.Errorf("%d warnings in one conversation:\n%s", n, p.log)
	}
}

func TestThinking_CutOffOrNotSaved(t *testing.T) {
	m := newModel(t, "acmebank")
	host := ""
	m.reply = func(body []byte) []block {
		host = strings.Fields(gjson.GetBytes(body, "messages.0.content").String())[3]
		return []block{{typ: "thinking", text: "about " + host + " and", signature: "sig", cutOff: true}}
	}
	p := startProxy(t, m, t.TempDir())
	a := &agent{t: t, stream: true}
	got, err := a.say(p, replySecrets)
	if err == nil || len(got) != 1 || got[0]["thinking"] != "about db01.acmebank.com and" || got[0]["signature"] != nil {
		t.Errorf("%v, %v", got, err)
	}
	// If the original cannot be saved, the agent must not get a block it
	// could not send back.
	for _, stream := range []bool{true, false} {
		p := startProxy(t, m, t.TempDir())
		m.reply = func(body []byte) []block {
			host = strings.Fields(gjson.GetBytes(body, "messages.0.content").String())[3]
			_ = p.store.Close()
			return []block{{typ: "thinking", text: "about " + host, signature: "sig"}, {typ: "text", text: "after"}}
		}
		a := &agent{t: t, stream: stream}
		got, err := a.say(p, replySecrets)
		if err == nil || strings.Contains(fmt.Sprint(got), "sig") || strings.Contains(fmt.Sprint(got), "after") {
			t.Errorf("stream %v: got %v, %v", stream, got, err)
		}
	}
}

func TestThinking_TokenRemoved(t *testing.T) {
	m := newModel(t)
	wrote := ""
	m.reply = func(body []byte) []block {
		wrote = "about " + strings.Fields(gjson.GetBytes(body, "messages.0.content").String())[3]
		return []block{{typ: "thinking", text: wrote, signature: "s1"}, {typ: "text", text: strings.ToUpper(wrote)}}
	}
	p := startProxy(t, m, t.TempDir())
	a := &agent{t: t, stream: true}
	a.mustSay(p, replySecrets)
	first := wrote
	if _, err := p.store.Delete("acmebank.com"); err != nil {
		t.Fatal(err)
	}
	a.mustSay(p, "go on")
	sent := m.thinkingSent()
	if sent[0] != first {
		t.Errorf("sent %q, wrote %q", sent[0], first)
	}
	if text := gjson.GetBytes(m.body, "messages.1.content.1.text").String(); strings.Contains(strings.ToLower(text), "acmebank") || strings.EqualFold(text, first) {
		t.Errorf("a saved text with a removed placeholder was sent: %q", text)
	}
}

func TestReplies_SentBackAsWritten(t *testing.T) {
	m := newModel(t, "acmebank", "10.20.30", "Harbor#Lamp42")
	var wrote []block
	m.reply = func(body []byte) []block {
		if wrote == nil {
			host := strings.Fields(gjson.GetBytes(body, "messages.0.content").String())[3]
			bare := strings.Split(host, ".")[1]
			wrote = []block{
				{typ: "text", text: "Domain " + bare + ", realm " + strings.ToUpper(host) + ", host " + host},
				{typ: "tool_use", text: `{"command": "kinit ` + strings.ToUpper(host) + `", "note": "` + bare + `", "n": 1}`},
			}
		}
		return wrote
	}
	for _, stream := range []bool{true, false} {
		wrote = nil
		p := startProxy(t, m, t.TempDir())
		a := &agent{t: t, stream: stream}
		got := a.mustSay(p, replySecrets)
		if s := fmt.Sprintf("%s", got); strings.Contains(strings.ToLower(s), "tok") {
			t.Errorf("the agent got %s", s)
		}
		shown := got[0]["text"].(string)
		a.mustSay(p, shown) // the user pastes the reply
		if sent := gjson.GetBytes(m.body, "messages.1.content.0.text").String(); sent != wrote[0].text {
			t.Errorf("stream %v: sent back %q, wrote %q", stream, sent, wrote[0].text)
		}
		sent, was := gjson.GetBytes(m.body, "messages.1.content.1.input"), gjson.Parse(wrote[1].text)
		if sent.Get("command").String() != was.Get("command").String() || sent.Get("note").String() != was.Get("note").String() {
			t.Errorf("stream %v: sent back %s, wrote %s", stream, sent.Raw, was.Raw)
		}
		if user := gjson.GetBytes(m.body, "messages.2.content").String(); user == wrote[0].text {
			t.Error("a saved reply was used for a user message")
		}
	}
}

func TestReplies_TwoAgentsAtOnce(t *testing.T) {
	m := newModel(t, "acmebank")
	m.reply = func(body []byte) []block {
		f := strings.Fields(gjson.GetBytes(body, "messages.0.content").String())
		return []block{{typ: "thinking", text: "agent " + f[0] + " looks at " + f[1], signature: "sig" + f[0]}, {typ: "text", text: "ok " + f[1]}}
	}
	p := startProxy(t, m, t.TempDir())
	var wg sync.WaitGroup
	for n := range 8 {
		wg.Go(func() {
			a := &agent{t: t, stream: true}
			for turn := range 5 {
				text := "go on"
				if turn == 0 {
					text = fmt.Sprintf("%d host%d.acmebank.com", n, n)
				}
				got, err := a.say(p, text)
				if err != nil || got[0]["thinking"] != fmt.Sprintf("agent %d looks at host%d.acmebank.com", n, n) {
					t.Errorf("agent %d: %v, %v", n, got, err)
				}
			}
		})
	}
	wg.Wait()
	if strings.Contains(p.log.String(), "without its text") {
		t.Error("a block was not known")
	}
}

func TestReplies_ChatCompletions(t *testing.T) {
	var last []byte
	var wrote string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last, _ = io.ReadAll(r.Body)
		if bytes.Contains(last, []byte("acmebank")) {
			t.Errorf("sent %s", last)
		}
		if wrote == "" {
			wrote = strings.ToUpper(strings.Fields(gjson.GetBytes(last, "messages.0.content").String())[3])
		}
		args := fmt.Sprintf(`{"cmd": "kinit %s"}`, wrote)
		msg := map[string]any{"content": "realm " + wrote, "reasoning_content": "think " + wrote,
			"tool_calls": []any{map[string]any{"index": 0, "id": "c", "type": "function", "function": map[string]any{"name": "sh", "arguments": args}}}}
		if !gjson.GetBytes(last, "stream").Bool() {
			w.Header().Set("Content-Type", "application/json")
			msg["role"] = "assistant"
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": "tool_calls"}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := func(delta map[string]any, finish any) {
			data, _ := json.Marshal(map[string]any{"id": "x", "choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
		}
		for _, f := range []string{"reasoning_content", "content"} {
			for _, c := range msg[f].(string) {
				chunk(map[string]any{f: string(c)}, nil)
			}
		}
		chunk(map[string]any{"tool_calls": msg["tool_calls"]}, nil)
		chunk(map[string]any{}, "tool_calls")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()
	for _, stream := range []bool{false, true} {
		wrote = ""
		front := newTestServer(t, upstream)
		post := func(v any) string {
			data, _ := json.Marshal(v)
			resp, err := http.Post(front.URL+"/v1/chat/completions", "application/json", bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			out, _ := io.ReadAll(resp.Body)
			if strings.Contains(strings.ToLower(string(out)), "tok") && !strings.Contains(string(out), "token") {
				t.Errorf("the agent got %s", out)
			}
			return string(out)
		}
		user := map[string]any{"role": "user", "content": replySecrets}
		post(map[string]any{"model": "m", "stream": stream, "messages": []any{user}})
		host := "DB01.ACMEBANK.COM"
		post(map[string]any{"model": "m", "messages": []any{user, map[string]any{"role": "assistant", "content": "realm " + host, "reasoning_content": "think " + host,
			"tool_calls": []any{map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": "sh", "arguments": `{"cmd":"kinit ` + host + `"}`}}}},
			map[string]any{"role": "tool", "tool_call_id": "c", "content": "realm " + host}}})
		a := gjson.GetBytes(last, "messages.1")
		for _, got := range [][2]string{{a.Get("content").String(), "realm " + wrote}, {a.Get("reasoning_content").String(), "think " + wrote},
			{a.Get("tool_calls.0.function.arguments").String(), `{"cmd":"kinit ` + wrote + `"}`}} {
			if got[0] != got[1] {
				t.Errorf("stream %v: sent back %q, wrote %q", stream, got[0], got[1])
			}
		}
		if tool := gjson.GetBytes(last, "messages.2.content").String(); tool == "realm "+wrote {
			t.Error("a saved reply was used for a tool's result")
		}
	}
}

// A value the model repeated is recognized only later.
func TestThinking_ValueRecognizedLater(t *testing.T) {
	m := newModel(t)
	m.reply = func([]byte) []block {
		return []block{{typ: "thinking", text: "so Zebra!Lamp77 opened it, see notes.example.com", signature: "s1"}, {typ: "text", text: "done with Zebra!Lamp77"}}
	}
	p := startProxy(t, m, t.TempDir())
	a := &agent{t: t, stream: true}
	a.mustSay(p, "I tried Zebra!Lamp77 at site A")
	a.mustSay(p, "go on")
	if sent := m.thinkingSent(); sent[0] != "so Zebra!Lamp77 opened it, see notes.example.com" {
		t.Fatalf("sent %q", sent)
	}
	m.secret = []string{"Zebra!Lamp77"}
	m.reply = func([]byte) []block { return []block{{typ: "text", text: "ok"}} }
	a.mustSay(p, "at site B password=Zebra!Lamp77")
	a.mustSay(p, "and Zebra!Lamp77 at site C")
	if sent := m.thinkingSent(); sent[0] != "" || strings.Count(p.log.String(), "without its text") != 1 {
		t.Errorf("sent %q, log %s", sent, p.log)
	}
	// One placeholder in all three.
	tok, _ := p.store.LookupToken("Zebra!Lamp77")
	if tok == "" || strings.Count(string(m.body), tok) != 5 { // 3 of the user's, 2 replies
		t.Errorf("%d of %q in %s", strings.Count(string(m.body), tok), tok, m.body)
	}
}

// A "connector_text" block has not been seen from Claude Code. If one
// comes it is a signed text, like "thinking".
func TestConnectorText(t *testing.T) {
	m := newModel(t, "acmebank")
	wrote := ""
	m.reply = func(body []byte) []block {
		if wrote == "" {
			wrote = "about " + strings.Fields(gjson.GetBytes(body, "messages.0.content").String())[3]
		}
		return []block{{typ: "connector_text", text: wrote, signature: "s1"}, {typ: "text", text: "ok"}}
	}
	p := startProxy(t, m, t.TempDir())
	a := &agent{t: t, stream: true}
	if got := a.mustSay(p, replySecrets); got[0]["connector_text"] != "about db01.acmebank.com" || got[0]["signature"] != "s1" {
		t.Errorf("the agent got %v", got)
	}
	a.messages = append(a.messages, map[string]any{"role": "assistant", "content": []any{
		map[string]any{"type": "connector_text", "connector_text": "on db02.acmebank.com", "signature": "other"},
		map[string]any{"type": "connector_text", "connector_text": "on db03.acmebank.com"},
	}})
	a.mustSay(p, "go on")
	sent := gjson.GetBytes(m.body, "messages.1.content.0.connector_text").String()
	unknown := gjson.GetBytes(m.body, "messages.2.content.0.connector_text").String()
	unsigned := gjson.GetBytes(m.body, "messages.2.content.1.connector_text").String()
	if sent != wrote || unknown != "" || !strings.HasPrefix(unsigned, "on db03.tok") {
		t.Errorf("sent %q, %q, %q", sent, unknown, unsigned)
	}
}
