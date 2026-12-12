package jsonwalk

import (
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
)

// This file walks the OpenAI Chat Completions shape: the body of a POST to
// a path ending in /chat/completions, and the chat.completion object a
// non-streamed reply returns. It is a separate walker from the Messages one
// in walk.go, sharing its body checks (checkBody), its byte-preserving
// splice (apply), and its value redaction (redactValue).
//
// It differs from the Messages walk in three deliberate ways.
//
// It is strict about fields. Every field it walks into is checked against
// the fields that shape is known to have, and a field it does not know
// blocks the request, because a field nobody has looked at could carry
// client text straight to the model. The one exception is a field whose
// value is a number, a boolean, or null: no such value can hold client
// text, and providers add plenty of these (z.ai's tool_stream flag, for
// one), so they pass.
//
// It scans system and developer messages. The Messages walk skips the
// top-level "system" field because Claude Code writes only its own
// boilerplate there. A Chat Completions client has no separate field: its
// system prompt is an ordinary message, and OpenCode's carries the working
// directory path and the project's AGENTS.md, both of which can name the
// client.
//
// A tool call's arguments are JSON text inside a string. They are redacted
// as JSON, key by key and value by value (see jsonTextTransform), the same
// as a tool_use input in the Messages walk.
//
// Prompt caching. Chat Completions providers cache by exact prefix, so a
// request must redact to the same bytes every time it is resent. Tokens
// are deterministic per value, apply splices only the changed values, and
// tool definitions (the client's own, like Claude Code's built-in tools)
// are never rewritten, so a conversation's earlier turns come out
// byte-identical on every turn.

// chatTopLevelFields are the request fields this walker knows. "messages"
// and "tools" are walked below. The rest hold a model name, enums, stop
// sequences, token biases, or a cache key, and are passed through as they
// are. Free-form fields such as "user", "metadata", "response_format" and
// "prediction" are left out on purpose, so a request carrying one is
// blocked.
var chatTopLevelFields = map[string]bool{
	"model": true, "messages": true, "tools": true, "tool_choice": true,
	"stop": true, "stream_options": true, "reasoning_effort": true,
	"thinking": true, "service_tier": true, "prompt_cache_key": true,
	"modalities": true, "audio": true, "logit_bias": true,
	"verbosity": true,
}

// chatMessageFields are the fields a request message is known to have.
var chatMessageFields = map[string]bool{
	"role": true, "content": true, "name": true, "tool_calls": true,
	"tool_call_id": true, "refusal": true, "reasoning_content": true,
	"function_call": true, "audio": true,
}

var chatRoles = map[string]bool{
	"system": true, "developer": true, "user": true,
	"assistant": true, "tool": true, "function": true,
}

// chatPaths collects what a Chat Completions body needs redacted, split by
// how each value must be treated.
type chatPaths struct {
	text     []string // plain-text strings
	jsonText []string // strings holding JSON text: tool call arguments
	objects  []string // tool call arguments sent as a JSON object, not a string
}

// isScalar reports whether v is a number, a boolean, or null: a value that
// cannot carry client text.
func isScalar(v gjson.Result) bool {
	switch v.Type {
	case gjson.Number, gjson.True, gjson.False, gjson.Null:
		return true
	}
	return false
}

// TokenizeChat is Tokenize for a Chat Completions request body. It fails
// closed in the same cases Tokenize does, and also on any field the walker
// does not recognize (see collectChatRequest).
func TokenizeChat(raw []byte, tf func(string) (string, error)) ([]byte, error) {
	if err := checkBody(raw); err != nil {
		return nil, err
	}
	c, problem := collectChatRequest(gjson.ParseBytes(raw))
	if problem != "" {
		return nil, fmt.Errorf("chat completions request %s; blocking rather than risking unredacted content reaching the model", problem)
	}
	tf = protectSystemReminders(tf)
	out, err := apply(raw, c.text, c.objects, tf)
	if err != nil {
		return nil, err
	}
	// A second pass, over the result of the first: every change apply makes
	// is a pure value replacement, so the argument paths still point at the
	// same values.
	return apply(out, c.jsonText, nil, jsonTextTransform(tf))
}

// DetokenizeChatResponse is Detokenize for a non-streamed Chat Completions
// response. Like Detokenize it fails open: on any problem it returns raw
// unchanged, leaving tokens in place rather than corrupting the response.
func DetokenizeChatResponse(raw []byte, tf func(string) string) []byte {
	if !gjson.ValidBytes(raw) {
		return raw
	}
	c := collectChatResponse(gjson.ParseBytes(raw))
	etf := func(s string) (string, error) { return tf(s), nil }
	out, err := apply(raw, c.text, c.objects, etf)
	if err != nil {
		return raw
	}
	out, err = apply(out, c.jsonText, nil, jsonTextTransform(etf))
	if err != nil {
		return raw
	}
	return out
}

// DetokenizeJSONText restores tokens in a string whose value is JSON text,
// such as a tool call's arguments reassembled from a stream. It applies
// the same transform TokenizeChat uses on that field, in reverse, so the
// two directions agree on every value.
func DetokenizeJSONText(s string, tf func(string) string) string {
	out, err := jsonTextTransform(func(v string) (string, error) { return tf(v), nil })(s)
	if err != nil {
		return s
	}
	return out
}

// jsonTextTransform wraps tf for a string field whose value is itself JSON
// text: a tool call's arguments. A valid JSON object or array has each of
// its keys and string values redacted in place (see spliceJSONText), and
// every other byte, the model's spacing included, is kept. Scanning it as
// plain text instead would see each value in its escaped form (a Windows
// path's doubled backslashes), and restoring a value containing a quote or
// backslash into the text would break the JSON. Anything that is not a
// JSON object or array, including arguments the model left as broken
// JSON, is scanned as plain text, so nothing passes unscanned.
func jsonTextTransform(tf func(string) (string, error)) func(string) (string, error) {
	return func(s string) (string, error) {
		body := strings.TrimSpace(s)
		if !gjson.Valid(body) {
			return tf(s)
		}
		v := gjson.Parse(body)
		if !v.IsObject() && !v.IsArray() {
			return tf(s)
		}
		out, ok, err := spliceJSONText(body, v, tf)
		if err != nil {
			return "", err
		}
		if !ok {
			// The offsets did not line up, which they always should. Fall
			// back to rebuilding the value, which redacts the same strings
			// but drops the model's spacing.
			if out, err = redactValue(v, tf); err != nil {
				return "", err
			}
		}
		if out == body {
			return s, nil
		}
		lead := strings.Index(s, body)
		return s[:lead] + out + s[lead+len(body):], nil
	}
}

// spliceJSONText applies tf to every object key and string value inside
// v, a value parsed from doc, and splices each changed one back into doc
// at its own offset. ok is false if an offset gjson reported does not hold
// the value it claims to, in which case the caller falls back.
func spliceJSONText(doc string, v gjson.Result, tf func(string) (string, error)) (out string, ok bool, err error) {
	type edit struct {
		start, end int
		val        string
	}
	var edits []edit
	ok = true
	visitString := func(r gjson.Result) bool {
		orig := r.String()
		nv, terr := tf(orig)
		if terr != nil {
			err = terr
			return false
		}
		if nv == orig {
			return true
		}
		if r.Index < 0 || r.Index+len(r.Raw) > len(doc) || doc[r.Index:r.Index+len(r.Raw)] != r.Raw {
			ok = false
			return false
		}
		enc, eerr := jsonEncodeString(nv)
		if eerr != nil {
			err = eerr
			return false
		}
		edits = append(edits, edit{r.Index, r.Index + len(r.Raw), string(enc)})
		return true
	}
	var walk func(r gjson.Result) bool
	walk = func(r gjson.Result) bool {
		switch {
		case r.Type == gjson.String:
			return visitString(r)
		case r.IsObject():
			cont := true
			r.ForEach(func(k, val gjson.Result) bool {
				cont = visitString(k) && walk(val)
				return cont
			})
			return cont
		case r.IsArray():
			cont := true
			r.ForEach(func(_, val gjson.Result) bool {
				cont = walk(val)
				return cont
			})
			return cont
		}
		return true
	}
	walk(v)
	if err != nil || !ok {
		return "", ok, err
	}
	var b strings.Builder
	last := 0
	for _, e := range edits {
		if e.start < last {
			return "", false, nil
		}
		b.WriteString(doc[last:e.start])
		b.WriteString(e.val)
		last = e.end
	}
	b.WriteString(doc[last:])
	return b.String(), true, nil
}

// collectChatRequest returns what a Chat Completions request needs
// redacted, or a non-empty problem naming the first thing it does not
// recognize.
func collectChatRequest(root gjson.Result) (c chatPaths, problem string) {
	if !root.IsObject() {
		return c, "body is not a JSON object"
	}
	root.ForEach(func(k, v gjson.Result) bool {
		if !chatTopLevelFields[k.String()] && !isScalar(v) {
			problem = fmt.Sprintf("has an unrecognized top-level field %q", k.String())
		}
		return problem == ""
	})
	if problem != "" {
		return c, problem
	}

	msgs := root.Get("messages")
	if msgs.Exists() && !msgs.IsArray() {
		return c, `has a "messages" field that is not an array`
	}
	msgs.ForEach(func(i, msg gjson.Result) bool {
		if p := c.message(msg, fmt.Sprintf("messages.%d", i.Int())); p != "" {
			problem = fmt.Sprintf("message %d %s", i.Int(), p)
		}
		return problem == ""
	})
	if problem != "" {
		return c, problem
	}

	tools := root.Get("tools")
	if tools.Exists() && tools.Type != gjson.Null && !tools.IsArray() {
		return c, `has a "tools" field that is not an array`
	}
	tools.ForEach(func(i, tool gjson.Result) bool {
		if p := chatToolProblem(tool); p != "" {
			problem = fmt.Sprintf("tool %d %s", i.Int(), p)
		}
		return problem == ""
	})
	return c, problem
}

// message collects one request message's redactable fields, or returns
// what about it is not recognized.
func (c *chatPaths) message(msg gjson.Result, base string) string {
	if !msg.IsObject() {
		return "is not an object"
	}
	var problem string
	msg.ForEach(func(k, v gjson.Result) bool {
		if !chatMessageFields[k.String()] && !isScalar(v) {
			problem = fmt.Sprintf("has an unrecognized field %q", k.String())
		}
		return problem == ""
	})
	if problem != "" {
		return problem
	}
	role := msg.Get("role")
	if role.Type != gjson.String || !chatRoles[role.String()] {
		return fmt.Sprintf("has an unrecognized role %q", role.String())
	}

	switch content := msg.Get("content"); {
	case content.Type == gjson.String:
		c.text = append(c.text, base+".content")
	case !content.Exists() || content.Type == gjson.Null:
	case content.IsArray():
		content.ForEach(func(j, part gjson.Result) bool {
			if p := c.contentPart(part, fmt.Sprintf("%s.content.%d", base, j.Int())); p != "" {
				problem = fmt.Sprintf("content part %d %s", j.Int(), p)
			}
			return problem == ""
		})
		if problem != "" {
			return problem
		}
	default:
		return `has a "content" field that is not a string, an array, or null`
	}

	if name := msg.Get("name"); name.Exists() {
		if name.Type != gjson.String {
			return `has a "name" that is not a string`
		}
		// A function message's name identifies the function it answers and
		// must match it byte for byte. Any other role's name is a free-form
		// label for the participant, which can be a person's name.
		if role.String() != "function" {
			c.text = append(c.text, base+".name")
		}
	}
	if id := msg.Get("tool_call_id"); id.Exists() && id.Type != gjson.String {
		return `has a "tool_call_id" that is not a string`
	}
	for _, f := range []string{"refusal", "reasoning_content"} {
		switch v := msg.Get(f); {
		case v.Type == gjson.String:
			c.text = append(c.text, base+"."+f)
		case v.Exists() && v.Type != gjson.Null:
			return fmt.Sprintf("has a %q that is not a string", f)
		}
	}
	// An assistant message's audio is a reference to earlier audio output,
	// by id only.
	if a := msg.Get("audio"); a.Exists() && a.Type != gjson.Null {
		if p := shapeProblem(a, "id"); p != "" {
			return "has an audio reference with " + p
		}
	}
	if fc := msg.Get("function_call"); fc.Exists() && fc.Type != gjson.Null {
		if p := shapeProblem(fc, "name", "arguments"); p != "" {
			return "has a function_call with " + p
		}
		if p := c.arguments(fc.Get("arguments"), base+".function_call.arguments"); p != "" {
			return "has a function_call that " + p
		}
	}
	if tcs := msg.Get("tool_calls"); tcs.Exists() && tcs.Type != gjson.Null {
		if !tcs.IsArray() {
			return `has a "tool_calls" field that is not an array`
		}
		tcs.ForEach(func(j, tc gjson.Result) bool {
			if p := c.toolCall(tc, fmt.Sprintf("%s.tool_calls.%d", base, j.Int())); p != "" {
				problem = fmt.Sprintf("tool call %d %s", j.Int(), p)
			}
			return problem == ""
		})
	}
	return problem
}

// contentPart collects one part of an array-form message content.
func (c *chatPaths) contentPart(part gjson.Result, base string) string {
	typ := part.Get("type").String()
	switch typ {
	case "text", "refusal":
		if p := shapeProblem(part, "type", typ, "cache_control"); p != "" {
			return fmt.Sprintf("of type %q has %s", typ, p)
		}
		if part.Get(typ).Type != gjson.String {
			return fmt.Sprintf("of type %q has no string %q", typ, typ)
		}
		c.text = append(c.text, base+"."+typ)
	case "image_url", "input_audio", "video_url":
		// Media: a URL or a base64 payload, with no text to redact, the
		// same as an image or document block in the Messages walk.
		if p := shapeProblem(part, "type", typ, "cache_control"); p != "" {
			return fmt.Sprintf("of type %q has %s", typ, p)
		}
	default:
		// "file" lands here on purpose: its filename is free text that
		// can name the client.
		return fmt.Sprintf("has an unrecognized type %q", typ)
	}
	return ""
}

// toolCall collects one entry of an assistant message's tool_calls.
func (c *chatPaths) toolCall(tc gjson.Result, base string) string {
	if p := shapeProblem(tc, "id", "type", "function", "custom", "index"); p != "" {
		return "has " + p
	}
	typ := tc.Get("type").String()
	if typ == "" && tc.Get("function").Exists() && !tc.Get("custom").Exists() {
		typ = "function" // some clients leave the type out of a function call
	}
	switch typ {
	case "function":
		fn := tc.Get("function")
		if p := shapeProblem(fn, "name", "arguments"); p != "" {
			return "has a function with " + p
		}
		return c.arguments(fn.Get("arguments"), base+".function.arguments")
	case "custom":
		cu := tc.Get("custom")
		if p := shapeProblem(cu, "name", "input"); p != "" {
			return "has a custom tool call with " + p
		}
		switch in := cu.Get("input"); {
		case in.Type == gjson.String:
			c.text = append(c.text, base+".custom.input")
		case in.Exists() && in.Type != gjson.Null:
			return "has a custom tool call input that is not a string"
		}
		return ""
	default:
		return fmt.Sprintf("has an unrecognized type %q", typ)
	}
}

// arguments collects a function call's arguments: normally JSON text in a
// string, occasionally a bare JSON object.
func (c *chatPaths) arguments(v gjson.Result, path string) string {
	switch {
	case !v.Exists() || v.Type == gjson.Null:
	case v.Type == gjson.String:
		c.jsonText = append(c.jsonText, path)
	case v.IsObject():
		c.objects = append(c.objects, path)
	default:
		return "has arguments that are neither a string nor an object"
	}
	return ""
}

// chatToolProblem checks one tool definition's shape. Definitions are the
// client's own tooling, like Claude Code's built-in tools, so they are not
// scanned, but a definition of a kind this walker does not know blocks the
// request rather than riding through unexamined.
func chatToolProblem(tool gjson.Result) string {
	if p := shapeProblem(tool, "type", "function", "cache_control"); p != "" {
		return "has " + p
	}
	if t := tool.Get("type").String(); t != "function" {
		return fmt.Sprintf("has an unrecognized type %q", t)
	}
	if p := shapeProblem(tool.Get("function"), "name", "description", "parameters", "strict"); p != "" {
		return "has a function with " + p
	}
	return ""
}

// collectChatResponse returns what a non-streamed Chat Completions
// response needs detokenized. It never reports a problem: the response
// direction fails open.
func collectChatResponse(root gjson.Result) (c chatPaths) {
	root.Get("choices").ForEach(func(i, ch gjson.Result) bool {
		m := ch.Get("message")
		base := fmt.Sprintf("choices.%d.message", i.Int())
		switch content := m.Get("content"); {
		case content.Type == gjson.String:
			c.text = append(c.text, base+".content")
		case content.IsArray():
			content.ForEach(func(j, part gjson.Result) bool {
				if typ := part.Get("type").String(); (typ == "text" || typ == "refusal") && part.Get(typ).Type == gjson.String {
					c.text = append(c.text, fmt.Sprintf("%s.content.%d.%s", base, j.Int(), typ))
				}
				return true
			})
		}
		// "reasoning" is the name some providers use for reasoning_content.
		for _, f := range []string{"refusal", "reasoning_content", "reasoning"} {
			if m.Get(f).Type == gjson.String {
				c.text = append(c.text, base+"."+f)
			}
		}
		c.arguments(m.Get("function_call.arguments"), base+".function_call.arguments")
		m.Get("tool_calls").ForEach(func(j, tc gjson.Result) bool {
			tb := fmt.Sprintf("%s.tool_calls.%d", base, j.Int())
			c.arguments(tc.Get("function.arguments"), tb+".function.arguments")
			if tc.Get("custom.input").Type == gjson.String {
				c.text = append(c.text, tb+".custom.input")
			}
			return true
		})
		return true
	})
	return c
}
