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
// It scans every tool definition's description and schema text. The
// Messages walk scans only MCP tools, which Claude Code marks with a name
// prefix. A Chat Completions client has no such marker, and OpenCode's own
// tool descriptions can carry the working directory.
//
// Prompt caching. Chat Completions providers cache by exact prefix, so a
// request must redact to the same bytes every time it is resent. Tokens
// are deterministic per value and apply splices only the changed values,
// so a conversation's earlier turns, and its tool definitions, come out
// byte-identical on every turn.

// chatTopLevelFields are the request fields this walker knows. Each one
// whose value can be an object, an array or free text is checked or walked
// in collectChatRequest; the rest hold a model name, an enum or a cache
// key. Free-form fields such as "metadata" and "prediction" are left out on
// purpose, so a request carrying one is blocked.
var chatTopLevelFields = map[string]bool{
	"model": true, "messages": true, "tools": true, "tool_choice": true,
	"stop": true, "stream_options": true, "reasoning_effort": true,
	"thinking": true, "service_tier": true, "prompt_cache_key": true,
	"modalities": true, "audio": true, "logit_bias": true,
	"verbosity": true, "user": true, "response_format": true,
}

// chatMessageFields are the fields a request message is known to have.
var chatMessageFields = map[string]bool{
	"role": true, "content": true, "name": true, "tool_calls": true,
	"tool_call_id": true, "refusal": true, "reasoning_content": true,
	"reasoning": true, "annotations": true, "reasoning_details": true,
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

// holdsNoText reports whether v, an unrecognized field's value, has no
// string in it at any depth: numbers, switches and empty lists, such as
// vLLM's "chat_template_kwargs": {"enable_thinking": false}. An object's
// keys are names the client's code chose, like the field's own.
func holdsNoText(v gjson.Result) bool {
	if isScalar(v) {
		return true
	}
	if !v.IsObject() && !v.IsArray() {
		return false
	}
	ok := true
	v.ForEach(func(_, child gjson.Result) bool {
		ok = holdsNoText(child)
		return ok
	})
	return ok
}

// TokenizeChat is Tokenize for a Chat Completions request body. It fails
// closed in the same cases Tokenize does, and also on any field the walker
// does not recognize (see collectChatRequest).
func TokenizeChat(raw []byte, tf func(string) (string, error)) ([]byte, error) {
	return tokenizeChat(raw, tf, nil)
}

func tokenizeChat(raw []byte, tf func(string) (string, error), field FieldTransform) ([]byte, error) {
	if err := checkBody(raw); err != nil {
		return nil, err
	}
	c, problem := collectChatRequest(gjson.ParseBytes(raw))
	if problem != "" {
		return nil, shapeErrorf("chat completions request %s; blocking rather than risking unredacted content reaching the model", problem)
	}
	// No protectSystemReminders here: that exemption is for text Claude
	// Code writes, and Claude Code does not speak this API.
	out := raw
	var err error
	if field != nil {
		if out, err = tokenizeNamedObjects(out, c.objects, field); err != nil {
			return nil, err
		}
		if out, err = apply(out, c.jsonText, nil, func(s string) (string, error) { return tokenizeNamed(s, field) }); err != nil {
			return nil, err
		}
	}
	// Every pass works on the result of the one before: the changes are
	// pure value replacements, so the paths still point at the same values.
	if out, err = apply(out, c.text, c.objects, tf); err != nil {
		return nil, err
	}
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
		if !chatTopLevelFields[k.String()] && !holdsNoText(v) {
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

	// "user" is an end-user label the client may set, which can be a name
	// or an email address.
	switch u := root.Get("user"); {
	case u.Type == gjson.String:
		c.text = append(c.text, "user")
	case u.Exists() && u.Type != gjson.Null:
		return c, `has a "user" that is not a string`
	}
	// A cache key only has to stay the same from turn to turn, which its
	// placeholder does; clients build it from a folder or session name.
	switch k := root.Get("prompt_cache_key"); {
	case k.Type == gjson.String:
		c.text = append(c.text, "prompt_cache_key")
	case k.Exists() && k.Type != gjson.Null:
		return c, `has a "prompt_cache_key" that is not a string`
	}
	for _, f := range []string{"model", "service_tier", "reasoning_effort", "verbosity"} {
		if v := root.Get(f); v.IsObject() || v.IsArray() {
			return c, fmt.Sprintf("has a %q that is not a plain value", f)
		}
	}
	if p := responseFormatProblem(root.Get("response_format")); p != "" {
		return c, "has a response_format " + p
	}
	// Stop sequences are matched against the model's output, which carries
	// tokens, so tokenizing them keeps them matching what they did.
	switch stop := root.Get("stop"); {
	case stop.Type == gjson.String:
		c.text = append(c.text, "stop")
	case stop.IsArray():
		stop.ForEach(func(i, v gjson.Result) bool {
			if v.Type != gjson.String {
				problem = `has a "stop" entry that is not a string`
			}
			c.text = append(c.text, fmt.Sprintf("stop.%d", i.Int()))
			return problem == ""
		})
		if problem != "" {
			return c, problem
		}
	case stop.Exists() && stop.Type != gjson.Null:
		return c, `has a "stop" that is neither a string nor an array`
	}
	if p := chatOptionsProblem(root); p != "" {
		return c, p
	}

	tools := root.Get("tools")
	if tools.Exists() && tools.Type != gjson.Null && !tools.IsArray() {
		return c, `has a "tools" field that is not an array`
	}
	tools.ForEach(func(i, tool gjson.Result) bool {
		if p := c.tool(tool, fmt.Sprintf("tools.%d", i.Int())); p != "" {
			problem = fmt.Sprintf("tool %d %s", i.Int(), p)
		}
		return problem == ""
	})
	return c, problem
}

// chatOptionsProblem checks the known top-level fields whose value can be
// an object or an array, other than those collectChatRequest walks. None
// of them carries conversation text, but each is checked down to its
// leaves, so a subfield added later blocks the request instead of riding
// through unexamined.
func chatOptionsProblem(root gjson.Result) string {
	scalarLeaves := func(v gjson.Result, allowed ...string) string {
		if !v.Exists() || v.Type == gjson.Null {
			return ""
		}
		if p := shapeProblem(v, allowed...); p != "" {
			return p
		}
		var problem string
		v.ForEach(func(k, val gjson.Result) bool {
			if !isScalar(val) && val.Type != gjson.String {
				problem = fmt.Sprintf("field %q that is not a plain value", k.String())
			}
			return problem == ""
		})
		return problem
	}
	if p := scalarLeaves(root.Get("stream_options"), "include_usage", "include_obfuscation"); p != "" {
		return "has stream_options with " + p
	}
	if p := scalarLeaves(root.Get("thinking"), "type", "budget_tokens", "clear_thinking"); p != "" {
		return "has thinking with " + p
	}
	if p := scalarLeaves(root.Get("audio"), "voice", "format"); p != "" {
		return "has audio with " + p
	}
	if lb := root.Get("logit_bias"); lb.Exists() && lb.Type != gjson.Null {
		if !lb.IsObject() {
			return "has a logit_bias that is not an object"
		}
		var problem string
		lb.ForEach(func(k, v gjson.Result) bool {
			if v.Type != gjson.Number {
				problem = "has a logit_bias value that is not a number"
			}
			return problem == ""
		})
		if problem != "" {
			return problem
		}
	}
	if m := root.Get("modalities"); m.Exists() && m.Type != gjson.Null {
		var problem string
		if !m.IsArray() {
			return "has modalities that are not an array"
		}
		m.ForEach(func(_, v gjson.Result) bool {
			if s := v.String(); v.Type != gjson.String || (s != "text" && s != "audio") {
				problem = fmt.Sprintf("has an unrecognized modality %s", v.Raw)
			}
			return problem == ""
		})
		if problem != "" {
			return problem
		}
	}
	switch tc := root.Get("tool_choice"); {
	case !tc.Exists() || tc.Type == gjson.Null, tc.Type == gjson.String:
	case tc.IsObject():
		if p := shapeProblem(tc, "type", "function", "custom"); p != "" {
			return "has a tool_choice with " + p
		}
		for _, k := range []string{"function", "custom"} {
			if f := tc.Get(k); f.Exists() {
				if p := shapeProblem(f, "name"); p != "" {
					return fmt.Sprintf("has a tool_choice %s with %s", k, p)
				}
			}
		}
	default:
		return "has a tool_choice that is neither a string nor an object"
	}
	return ""
}

// message collects one request message's redactable fields, or returns
// what about it is not recognized.
func (c *chatPaths) message(msg gjson.Result, base string) string {
	if !msg.IsObject() {
		return "is not an object"
	}
	var problem string
	msg.ForEach(func(k, v gjson.Result) bool {
		if !chatMessageFields[k.String()] && !holdsNoText(v) {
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
			if part.Get("type").String() == "thinking" {
				if p := c.thinkingPart(part, fmt.Sprintf("%s.content.%d", base, j.Int())); p != "" {
					problem = fmt.Sprintf("content part %d %s", j.Int(), p)
				}
				return problem == ""
			}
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
	for _, f := range []string{"refusal", "reasoning_content", "reasoning"} {
		switch v := msg.Get(f); {
		case v.Type == gjson.String:
			c.text = append(c.text, base+"."+f)
		case v.Exists() && v.Type != gjson.Null:
			return fmt.Sprintf("has a %q that is not a string", f)
		}
	}
	collectReasoningDetails(msg.Get("reasoning_details"), base+".reasoning_details", role.String() == "assistant", &c.text)
	// Web citations a client sends back with the reply that had them.
	if an := msg.Get("annotations"); an.Exists() {
		collectAllStrings(an, base+".annotations", &c.text)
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

// thinkingPart collects the text of a part with what the model thought,
// as Mistral's reasoning models have it: a list of text parts, or a string.
func (c *chatPaths) thinkingPart(part gjson.Result, base string) string {
	if p := collectOddStrings(part.Get("thinking"), base+".thinking", &c.text); p != "" {
		return "has " + p
	}
	if p := collectOtherFields(part, base, &c.text, "thinking"); p != "" {
		return "has " + p
	}
	return ""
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
		// same as an image or document block in the Messages walk. Each
		// type has its own block setting in TokenizeChatWith; a new type
		// added here needs one there too.
		if p := shapeProblem(part, "type", typ, "cache_control"); p != "" {
			return fmt.Sprintf("of type %q has %s", typ, p)
		}
		if p := mediaProblem(part.Get(typ)); p != "" {
			return fmt.Sprintf("of type %q has %s", typ, p)
		}
	case "file":
		// An attached file, a PDF in practice. Its data is passed as it is,
		// the same as a document block in the Messages walk; its filename
		// is free text that can name the client, so it is scanned.
		if p := shapeProblem(part, "type", "file", "cache_control"); p != "" {
			return "of type \"file\" has " + p
		}
		f := part.Get("file")
		if p := shapeProblem(f, "filename", "file_data", "file_id"); p != "" {
			return "of type \"file\" has a file with " + p
		}
		switch fn := f.Get("filename"); {
		case fn.Type == gjson.String:
			c.text = append(c.text, base+".file.filename")
		case fn.Exists() && fn.Type != gjson.Null:
			return "of type \"file\" has a filename that is not a string"
		}
	default:
		return fmt.Sprintf("has an unrecognized type %q", typ)
	}
	return ""
}

// mediaProblem checks what a media part holds: a plain URL string, or an
// object of the known fields, each a plain value.
func mediaProblem(m gjson.Result) string {
	if m.Type == gjson.String {
		return ""
	}
	if p := shapeProblem(m, "url", "detail", "data", "format"); p != "" {
		return p
	}
	var problem string
	m.ForEach(func(k, v gjson.Result) bool {
		if !isScalar(v) && v.Type != gjson.String {
			problem = fmt.Sprintf("a field %q that is not a plain value", k.String())
		}
		return problem == ""
	})
	return problem
}

// toolCall collects one entry of an assistant message's tool_calls.
func (c *chatPaths) toolCall(tc gjson.Result, base string) string {
	if p := shapeProblem(tc, "id", "type", "function", "custom", "index", "extra_content"); p != "" {
		return "has " + p
	}
	// Gemini's thought signature, an opaque value the model needs back,
	// like a thinking block's signature in the Messages walk.
	if ec := tc.Get("extra_content"); ec.Exists() {
		if p := shapeProblem(ec, "google"); p != "" {
			return "has extra_content with " + p
		}
		if p := shapeProblem(ec.Get("google"), "thought_signature"); p != "" {
			return "has extra_content with " + p
		}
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

// tool collects one tool definition's free text: its description, and
// the description, title and sample values in its parameter schema (see
// collectSchemaPaths). Names and the schema's structure are left alone, so
// the tool still validates the same calls. A definition of a kind this
// walker does not know blocks the request.
func (c *chatPaths) tool(tool gjson.Result, base string) string {
	if tool.Get("type").String() == "custom" {
		return c.customTool(tool, base)
	}
	if p := shapeProblem(tool, "type", "function", "cache_control"); p != "" {
		return "has " + p
	}
	if t := tool.Get("type").String(); t != "function" {
		return fmt.Sprintf("has an unrecognized type %q", t)
	}
	fn := tool.Get("function")
	if p := shapeProblem(fn, "name", "description", "parameters", "strict"); p != "" {
		return "has a function with " + p
	}
	switch d := fn.Get("description"); {
	case d.Type == gjson.String:
		c.text = append(c.text, base+".function.description")
	case d.Exists() && d.Type != gjson.Null:
		return "has a description that is not a string"
	}
	collectSchemaPaths(fn.Get("parameters"), base+".function.parameters", &c.text)
	return ""
}

// customTool is tool for one that takes free text instead of arguments:
// its description, and the grammar that text has to follow.
func (c *chatPaths) customTool(tool gjson.Result, base string) string {
	if p := shapeProblem(tool, "type", "custom", "cache_control"); p != "" {
		return "has " + p
	}
	custom := tool.Get("custom")
	if p := shapeProblem(custom, "name", "description", "format"); p != "" {
		return "has a custom tool with " + p
	}
	if d := custom.Get("description"); d.Type == gjson.String {
		c.text = append(c.text, base+".custom.description")
	} else if d.Exists() && d.Type != gjson.Null {
		return "has a description that is not a string"
	}
	if p := collectOddStrings(custom.Get("format"), base+".custom.format", &c.text); p != "" {
		return "has " + p
	}
	return ""
}

// sealedDetails are the fields of a reasoning detail that must go back as
// they came: sealed text, what signs or names a part, and its kind.
var sealedDetails = map[string]bool{"type": true, "id": true, "format": true, "index": true, "signature": true, "data": true}

// collectReasoningDetails collects the readable text of reasoning_details, a
// provider's list of what the model thought: "text" and "summary", and
// anything unknown. Text with a signature is left to signedDetail.
func collectReasoningDetails(details gjson.Result, base string, ofModel bool, out *[]string) {
	if !details.IsArray() {
		collectAllStrings(details, base, out)
		return
	}
	details.ForEach(func(i, item gjson.Result) bool {
		at := fmt.Sprintf("%s.%d", base, i.Int())
		if !item.IsObject() {
			collectAllStrings(item, at, out)
			return true
		}
		_, _, signed := signedDetail(item)
		signed = signed && ofModel // nobody else signs any
		item.ForEach(func(k, v gjson.Result) bool {
			name := k.String()
			if sealedDetails[name] && !v.IsObject() && !v.IsArray() || signed && name == "text" {
				return true
			}
			collectAllStrings(v, at+"."+escapeGJSONKey(name), out)
			return true
		})
		return true
	})
}

// signedDetail returns the text and signature of a detail that has both. It
// is settled as a signed thinking block is; see originals.
func signedDetail(item gjson.Result) (text, signature string, ok bool) {
	text, signature = item.Get("text").String(), item.Get("signature").String()
	return text, signature, signature != "" && item.Get("signature").Type == gjson.String && item.Get("text").Type == gjson.String
}

// responseFormatProblem checks a requested output format. Like a tool
// definition it is the client's own schema, not conversation content, so
// it is checked for shape but not rewritten.
func responseFormatProblem(rf gjson.Result) string {
	if !rf.Exists() || rf.Type == gjson.Null {
		return ""
	}
	if p := shapeProblem(rf, "type", "json_schema"); p != "" {
		return "with " + p
	}
	switch t := rf.Get("type").String(); t {
	case "text", "json_object":
		if rf.Get("json_schema").Exists() {
			return fmt.Sprintf("of type %q with a json_schema", t)
		}
	case "json_schema":
		if p := shapeProblem(rf.Get("json_schema"), "name", "description", "schema", "strict"); p != "" {
			return "with a json_schema with " + p
		}
	default:
		return fmt.Sprintf("of unrecognized type %q", t)
	}
	return ""
}

// collectChatResponse returns what a non-streamed Chat Completions
// response needs detokenized. It never reports a problem: the response
// direction fails open.
func collectChatResponse(root gjson.Result) (c chatPaths) {
	if root.Get("error.message").Type == gjson.String {
		c.text = append(c.text, "error.message")
	}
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
				} else if typ == "thinking" {
					collectOddStrings(part.Get("thinking"), fmt.Sprintf("%s.content.%d.thinking", base, j.Int()), &c.text)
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
		collectAllStrings(m.Get("annotations"), base+".annotations", &c.text)
		collectReasoningDetails(m.Get("reasoning_details"), base+".reasoning_details", true, &c.text)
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
