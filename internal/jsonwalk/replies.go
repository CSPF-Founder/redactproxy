package jsonwalk

import (
	"errors"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// This file handles the model's own replies: saving what it wrote as they
// come in, and putting that back where the agent sends them as history.
// See redact's replies.go for why.

// thinkingFields names the text of each block type that is signed.
var thinkingFields = map[string]string{"thinking": "thinking", "connector_text": "connector_text"}

// SignedText returns the name and value of the text of a signed block. ok
// is false for any other block, and for one without its signature, which
// is text like any other.
func SignedText(block gjson.Result) (field, text, signature string, ok bool) {
	field, ok = thinkingFields[block.Get("type").String()]
	if !ok {
		return "", "", "", false
	}
	signature = block.Get("signature").String()
	v := block.Get(field)
	return field, v.String(), signature, signature != "" && v.Type == gjson.String
}

// chatReplyFields are the text fields of a Chat Completions reply.
var chatReplyFields = []string{"content", "reasoning_content", "reasoning", "refusal"}

type edit struct {
	start, end int
	val        string
}

var errOffsets = errors.New("a value is not where the parser reports it")

// splice puts edits, given as strings, into raw.
func splice(raw []byte, edits []edit) ([]byte, error) {
	if len(edits) == 0 {
		return raw, nil
	}
	slices.SortFunc(edits, func(a, b edit) int { return a.start - b.start })
	out := make([]byte, 0, len(raw))
	last := 0
	for _, e := range edits {
		if e.start < last {
			return nil, errOffsets
		}
		enc, err := jsonEncodeString(e.val)
		if err != nil {
			return nil, err
		}
		out = append(append(out, raw[last:e.start]...), enc...)
		last = e.end
	}
	return append(out, raw[last:]...), nil
}

// replyEditor collects the changes to one body.
type replyEditor struct {
	raw   []byte
	edits []edit
	err   error
}

func (ed *replyEditor) set(v gjson.Result, val string) {
	end := v.Index + len(v.Raw)
	if v.Index <= 0 || end > len(ed.raw) || string(ed.raw[v.Index:end]) != v.Raw {
		ed.err = errOffsets
		return
	}
	ed.edits = append(ed.edits, edit{v.Index, end, val})
}

// text puts back the original of v, a string of a reply.
func (ed *replyEditor) text(v gjson.Result, original func(string) (string, bool)) {
	if v.Type != gjson.String {
		return
	}
	if was, ok := original(v.String()); ok {
		ed.set(v, was)
	}
}

// leaves does so for every string value in v.
func (ed *replyEditor) leaves(v gjson.Result, original func(string) (string, bool)) {
	if v.Type == gjson.String {
		ed.text(v, original)
		return
	}
	if v.IsObject() || v.IsArray() {
		v.ForEach(func(_, val gjson.Result) bool {
			ed.leaves(val, original)
			return ed.err == nil
		})
	}
}

// eachMessage calls f for every message in a Messages or Chat
// Completions request, or in the requests of a batch.
func eachMessage(root gjson.Result, f func(msg gjson.Result) bool) {
	list := func(obj gjson.Result) {
		if msgs := obj.Get("messages"); msgs.IsArray() {
			msgs.ForEach(func(_, msg gjson.Result) bool { return f(msg) })
		}
	}
	list(root)
	if reqs := root.Get("requests"); reqs.IsArray() {
		reqs.ForEach(func(_, req gjson.Result) bool { list(req.Get("params")); return true })
	}
}

// originals returns raw with the model's replies as it wrote them, as far
// as opts knows, for the walk that follows to scan. Signed blocks, which
// the walk does not touch, are settled here.
func originals(raw []byte, opts Options, chat bool) ([]byte, error) {
	if opts.Reply == nil && opts.Thinking == nil && !chat {
		return raw, nil
	}
	ed := &replyEditor{raw: raw}
	reply := opts.Reply
	if reply == nil {
		reply = func(string) (string, bool) { return "", false }
	}
	block := func(b gjson.Result, assistant bool) bool {
		if field, text, signature, ok := SignedText(b); ok {
			if opts.Thinking != nil {
				out, err := opts.Thinking(signature, text)
				if err != nil {
					ed.err = err
				} else if out != text {
					ed.set(b.Get(field), out)
				}
			}
			return ed.err == nil
		}
		// Never for what a user or a tool wrote: the same text there is
		// that, and not a reply.
		if !assistant {
			return true
		}
		switch typ := b.Get("type").String(); typ {
		case "text", "thinking", "connector_text":
			ed.leaves(b.Get(typ), reply) // a list of text parts at Mistral
			ed.leaves(b.Get("citations"), reply)
		case "tool_use", "mcp_tool_use":
			ed.leaves(b.Get("input"), reply)
		case "advisor_tool_result":
			ed.leaves(b.Get("content"), reply)
		}
		return ed.err == nil
	}
	eachMessage(gjson.ParseBytes(raw), func(msg gjson.Result) bool {
		assistant := msg.Get("role").String() == "assistant"
		content := msg.Get("content")
		if content.IsArray() {
			content.ForEach(func(_, b gjson.Result) bool { return block(b, assistant) })
		} else if content.IsObject() {
			block(content, assistant)
		}
		if !assistant || ed.err != nil {
			return ed.err == nil
		}
		ed.text(content, reply)
		if !chat {
			return ed.err == nil
		}
		for _, f := range chatReplyFields[1:] {
			ed.text(msg.Get(f), reply)
		}
		ed.leaves(msg.Get("annotations"), reply)
		msg.Get("reasoning_details").ForEach(func(_, item gjson.Result) bool {
			text, signature, signed := signedDetail(item)
			switch {
			case !signed:
				ed.text(item.Get("text"), reply)
				ed.text(item.Get("summary"), reply)
			case opts.Thinking == nil:
				ed.set(item.Get("text"), "")
			default:
				out, err := opts.Thinking(signature, text)
				if err != nil {
					ed.err = err
				} else if out != text {
					ed.set(item.Get("text"), out)
				}
			}
			return ed.err == nil
		})
		msg.Get("tool_calls").ForEach(func(_, tc gjson.Result) bool {
			ed.text(tc.Get("custom.input"), reply)
			ed.arguments(tc.Get("function.arguments"), reply)
			return ed.err == nil
		})
		return ed.err == nil
	})
	if ed.err != nil {
		return nil, ed.err
	}
	return splice(raw, ed.edits)
}

// arguments does the same in a tool call's arguments, JSON in a string.
func (ed *replyEditor) arguments(v gjson.Result, original func(string) (string, bool)) {
	if v.Type != gjson.String {
		ed.leaves(v, original)
		return
	}
	out, err := jsonTextTransform(func(s string) (string, error) {
		if was, ok := original(s); ok {
			return was, nil
		}
		return s, nil
	})(v.String())
	if err != nil {
		ed.err = err
	} else if out != v.String() {
		ed.set(v, out)
	}
}

// SaveReply is told of each part of a reply that restoring changed.
type SaveReply struct {
	// Text gets a text, or a string in a tool call.
	Text func(restored, original string)
	// Thinking gets the text of a signed block. If it fails, the block
	// must not reach the agent.
	Thinking func(signature, restored, original string) error
}

// EachChange calls f for every string value that differs between two JSON
// values of the same form.
func EachChange(restored, original gjson.Result, f func(restored, original string)) {
	switch {
	case original.Type == gjson.String:
		if restored.Type == gjson.String && restored.String() != original.String() {
			f(restored.String(), original.String())
		}
	case original.IsObject() || original.IsArray():
		var vals []gjson.Result
		restored.ForEach(func(_, v gjson.Result) bool { vals = append(vals, v); return true })
		i := 0
		original.ForEach(func(_, v gjson.Result) bool {
			if i < len(vals) {
				EachChange(vals[i], v, f)
			}
			i++
			return true
		})
	}
}

// DetokenizeReply is Detokenize for a whole reply of the Messages API. It
// restores signed blocks too, and saves the originals.
func DetokenizeReply(raw []byte, tf func(string) string, save SaveReply) ([]byte, error) {
	out := Detokenize(raw, tf)
	if !gjson.ValidBytes(raw) {
		return out, nil
	}
	ed := &replyEditor{raw: out}
	for _, path := range []string{"content", "result.message.content"} {
		was, now := gjson.GetBytes(raw, path), gjson.GetBytes(out, path)
		if !was.IsArray() || !now.IsArray() {
			continue
		}
		blocks := now.Array()
		i := -1
		was.ForEach(func(_, b gjson.Result) bool {
			i++
			if i >= len(blocks) {
				return false
			}
			field, text, signature, ok := SignedText(b)
			if !ok {
				for _, f := range []string{"text", "thinking", "connector_text", "input", "citations"} {
					EachChange(blocks[i].Get(f), b.Get(f), save.Text)
				}
				if b.Get("type").String() == "advisor_tool_result" {
					EachChange(blocks[i].Get("content"), b.Get("content"), save.Text)
				}
				return true
			}
			restored := tf(text)
			if ed.err = save.Thinking(signature, restored, text); ed.err == nil && restored != text {
				ed.set(blocks[i].Get(field), restored)
			}
			return ed.err == nil
		})
		if ed.err != nil {
			return nil, ed.err
		}
	}
	return splice(out, ed.edits)
}

// DetokenizeChatReply is DetokenizeChatResponse that saves the originals.
// Signed reasoning whose original cannot be saved loses its signature, so
// that it comes back as text like any other.
func DetokenizeChatReply(raw []byte, tf func(string) string, save SaveReply) []byte {
	out := DetokenizeChatResponse(raw, tf)
	if !gjson.ValidBytes(raw) {
		return out
	}
	ed := &replyEditor{raw: out}
	now := gjson.GetBytes(out, "choices").Array()
	for i, ch := range gjson.GetBytes(raw, "choices").Array() {
		if i >= len(now) {
			break
		}
		was, is := ch.Get("message"), now[i].Get("message")
		for _, f := range chatReplyFields {
			EachChange(is.Get(f), was.Get(f), save.Text)
		}
		EachChange(is.Get("annotations"), was.Get("annotations"), save.Text)
		details := is.Get("reasoning_details").Array()
		for j, item := range was.Get("reasoning_details").Array() {
			if j >= len(details) {
				break
			}
			text, signature, signed := signedDetail(item)
			if !signed {
				EachChange(details[j].Get("text"), item.Get("text"), save.Text)
				EachChange(details[j].Get("summary"), item.Get("summary"), save.Text)
				continue
			}
			restored := tf(text)
			if err := save.Thinking(signature, restored, text); err != nil {
				ed.set(details[j].Get("signature"), "")
			}
			ed.set(details[j].Get("text"), restored)
		}
		calls := is.Get("tool_calls").Array()
		for j, tc := range was.Get("tool_calls").Array() {
			if j < len(calls) {
				SaveArguments(calls[j].Get("function.arguments").String(), tc.Get("function.arguments").String(), save.Text)
				EachChange(calls[j].Get("custom.input"), tc.Get("custom.input"), save.Text)
			}
		}
	}
	if spliced, err := splice(out, ed.edits); err == nil && ed.err == nil {
		return spliced
	}
	return out
}

// SaveArguments saves the strings of a tool call's arguments, JSON text.
func SaveArguments(restored, original string, save func(restored, original string)) {
	if restored == original {
		return
	}
	if was := strings.TrimSpace(original); gjson.Valid(was) && gjson.Valid(restored) {
		EachChange(gjson.Parse(restored), gjson.Parse(was), save)
		return
	}
	save(restored, original)
}
