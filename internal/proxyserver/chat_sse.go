package proxyserver

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/jsonwalk"
)

// This file streams a Chat Completions response (a run of
// "data: {chat.completion.chunk}" frames ending in "data: [DONE]"),
// restoring tokens as it goes. It is the Chat Completions counterpart of
// proxySSE and follows the same rules.
//
// Text (content, reasoning, refusal) is held back per choice until no
// token can be split across what has been sent and what is still to come,
// using the same two checks proxySSE uses: the engine's SafeFlushPoint and
// textFlushBoundary. What can be released goes out in the chunk that
// brought it.
//
// A tool call's arguments are JSON text arriving in fragments that can
// split anywhere, so they are held whole until the choice finishes. The
// rest of each tool-call delta (its index, id, type and name) goes out at
// once with the arguments taken out, so the client sees the call start;
// the restored arguments follow in one piece, in the chunk carrying the
// choice's finish_reason. A client reassembles arguments by appending
// fragments for the same index, so one whole fragment reads the same as
// many.
//
// The response direction fails open, as everywhere in this proxy: a chunk
// this code cannot parse is forwarded as it came.

// chatTextFields are the delta fields holding streamed text. "reasoning"
// is the name some providers use for what z.ai calls reasoning_content.
var chatTextFields = []string{"content", "reasoning_content", "reasoning", "refusal"}

// chatChoiceState is what one choice is holding back.
type chatChoiceState struct {
	text  map[string][]byte // per chatTextFields entry
	whole map[string]*wholeText
	tools map[int]*chatToolState
	// details are the parts of reasoning_details, by index and field.
	details map[detailKey]*detailState
}

// wholeText is a field's whole text, as the model wrote it and as the
// agent got it, to save (see saveReply).
type wholeText struct{ original, restored strings.Builder }

// restore returns text, held back until now, with its tokens restored.
func (cs *chatStream) restore(st *chatChoiceState, field string, text []byte) string {
	out := cs.s.engine.Detokenize(string(text))
	t := st.whole[field]
	if t == nil {
		t = &wholeText{}
		st.whole[field] = t
	}
	if int64(t.original.Len()+len(text)) <= cs.s.maxBodyBytes {
		_, _ = t.original.Write(text)
		_, _ = t.restored.WriteString(out)
	}
	return out
}

// detailKey names a part: some providers give a summary and a text the same
// index, or none at all (-1).
type detailKey struct {
	index int
	field string // "text" or "summary"
}

func keyOfDetail(item map[string]any) detailKey {
	k := detailKey{-1, "text"}
	if v, ok := item["index"]; ok && v != nil {
		k.index = jsonIndex(v)
	}
	if _, ok := item["text"].(string); !ok {
		if _, ok := item["summary"].(string); ok {
			k.field = "summary"
		}
	}
	return k
}

// detailState is one part of reasoning_details: what is held back of its
// text, and all of it, to save.
type detailState struct {
	head      map[string]any // its type, id, format and index
	held      []byte
	whole     wholeText
	signature bool
}

// detailItems rewrites the parts of reasoning_details in a delta: text gets
// only what is safe to release, restored. A part's signature comes last, and
// is sent on once the original it signs is saved.
func (cs *chatStream) detailItems(st *chatChoiceState, items []any) (changed bool) {
	for _, it := range items {
		item, _ := it.(map[string]any)
		if item == nil {
			continue
		}
		key := keyOfDetail(item)
		d := st.details[key]
		if d == nil {
			d = &detailState{}
			st.details[key] = d
		}
		head := map[string]any{}
		for _, k := range []string{"type", "id", "format", "index"} {
			if v, ok := item[k]; ok {
				head[k] = v
			}
		}
		d.head = head
		piece, hasText := item[key.field].(string)
		signature, _ := item["signature"].(string)
		if !hasText && (signature == "" || len(d.held) == 0 && d.whole.original.Len() == 0) {
			continue
		}
		buf := append(d.held, piece...)
		n := len(buf)
		if signature == "" {
			n = cs.flushLen(buf)
		}
		out := cs.restoreDetail(d, buf[:n])
		d.held = append([]byte(nil), buf[n:]...)
		if out != piece || !hasText {
			changed = true
			item[key.field] = out
		}
		if signature != "" {
			d.signature = true
			if err := cs.s.engine.SaveThinking(signature, d.whole.restored.String(), d.whole.original.String()); err != nil {
				cs.s.logger.Error("could not save the model's reasoning; sending it on without its signature", "err", err, "path", cs.path)
				delete(item, "signature")
				changed = true
			}
		}
	}
	return changed
}

// thinkingPart is where the text of "thinking" parts is held back. That of
// "text" parts is held with the content that comes as a string: both make
// one answer, and a placeholder can be cut between the two.
const thinkingPart = "content.thinking"

// contentParts rewrites content that is a list of parts, as Mistral's
// reasoning models stream it: {"type":"thinking","thinking":[{"type":"text",
// "text":"..."}]} first, then {"type":"text","text":"..."}. Text gets only
// what is safe to release, restored. Other parts stay as they are.
func (cs *chatStream) contentParts(st *chatChoiceState, parts []any, last bool) (kept []any, changed bool) {
	release := func(field, piece string, end bool) string {
		buf := append(st.text[field], piece...)
		n := len(buf)
		if !end {
			n = cs.flushLen(buf)
		}
		out := cs.restore(st, field, buf[:n])
		st.text[field] = append([]byte(nil), buf[n:]...)
		return out
	}
	// set puts a released text into part, and reports whether to keep it.
	set := func(part map[string]any, key, piece, out string) bool {
		if out == piece {
			return true
		}
		changed = true
		part[key] = out
		return out != ""
	}
	for i, p := range parts {
		part, _ := p.(map[string]any)
		switch part["type"] {
		case "text":
			if len(st.text[thinkingPart]) > 0 {
				kept, changed = append(kept, cs.restThinking(st)), true
			}
			if piece, ok := part["text"].(string); ok && !set(part, "text", piece, release("content", piece, last && !hasText(parts[i+1:]))) {
				continue
			}
		case "thinking":
			end := last || hasText(parts[i+1:])
			if piece, ok := part["thinking"].(string); ok {
				if !set(part, "thinking", piece, release(thinkingPart, piece, end)) && len(part) == 2 {
					continue
				}
				break
			}
			inner, _ := part["thinking"].([]any)
			var left []any
			for _, t := range inner {
				item, _ := t.(map[string]any)
				if piece, ok := item["text"].(string); ok && !set(item, "text", piece, release(thinkingPart, piece, end)) {
					continue
				}
				left = append(left, t)
			}
			if len(left) < len(inner) {
				if len(left) == 0 && len(part) == 2 {
					continue // nothing but text, all of it held back
				}
				part["thinking"] = append([]any{}, left...)
			}
		}
		kept = append(kept, p)
	}
	return kept, changed
}

// hasText reports whether parts has one of the answer.
func hasText(parts []any) bool {
	return slices.ContainsFunc(parts, func(p any) bool {
		part, _ := p.(map[string]any)
		return part["type"] == "text"
	})
}

// restThinking returns a part with the thinking still held.
func (cs *chatStream) restThinking(st *chatChoiceState) map[string]any {
	text := cs.restore(st, thinkingPart, st.text[thinkingPart])
	st.text[thinkingPart] = nil
	return map[string]any{"type": "thinking", "thinking": []any{map[string]any{"type": "text", "text": text}}}
}

// beginsAnswer reports whether delta has what comes after the thinking.
func beginsAnswer(delta map[string]any) bool {
	content, _ := delta["content"].(string)
	calls, _ := delta["tool_calls"].([]any)
	return content != "" || len(calls) > 0
}

// restoreAll restores every string in v, in place.
func (cs *chatStream) restoreAll(v any) (changed bool) {
	restore := func(val any, set func(string)) {
		s, ok := val.(string)
		if !ok {
			changed = cs.restoreAll(val) || changed
		} else if out := cs.s.engine.Detokenize(s); out != s {
			cs.s.saveReply(out, s)
			set(out)
			changed = true
		}
	}
	switch v := v.(type) {
	case []any:
		for i, val := range v {
			restore(val, func(s string) { v[i] = s })
		}
	case map[string]any:
		for k, val := range v {
			restore(val, func(s string) { v[k] = s })
		}
	}
	return changed
}

func (cs *chatStream) restoreDetail(d *detailState, text []byte) string {
	out := cs.s.engine.Detokenize(string(text))
	if int64(d.whole.original.Len()+len(text)) <= cs.s.maxBodyBytes {
		_, _ = d.whole.original.Write(text)
		_, _ = d.whole.restored.WriteString(out)
	}
	return out
}

// releaseDetails returns an item per part that still holds text. With next,
// the parts that follow, only those without an index of their own are done:
// others can take turns.
func (cs *chatStream) releaseDetails(st *chatChoiceState, next []any) (out []any) {
	going := map[detailKey]bool{}
	for _, it := range next {
		if item, _ := it.(map[string]any); item != nil {
			going[keyOfDetail(item)] = true
		}
	}
	byIndex := func(a, b detailKey) int {
		return cmp.Or(cmp.Compare(a.index, b.index), cmp.Compare(a.field, b.field))
	}
	for _, key := range slices.SortedFunc(maps.Keys(st.details), byIndex) {
		d := st.details[key]
		if len(d.held) == 0 || going[key] || len(next) > 0 && key.index >= 0 {
			continue
		}
		item := maps.Clone(d.head)
		item[key.field] = cs.restoreDetail(d, d.held)
		d.held = nil
		out = append(out, item)
	}
	return out
}

// save saves the texts of a choice that has ended.
func (cs *chatStream) save(st *chatChoiceState) {
	for _, d := range st.details {
		if !d.signature {
			cs.s.saveReply(d.whole.restored.String(), d.whole.original.String())
		}
	}
	for _, t := range st.whole {
		cs.s.saveReply(t.restored.String(), t.original.String())
	}
}

type chatToolState struct {
	id         string
	args       strings.Builder
	custom     bool // a custom tool call: its input is plain text, not JSON
	overflowed bool // see the cap in takeArguments
}

type chatStream struct {
	s        *Server
	w        http.ResponseWriter
	flusher  http.Flusher
	path     string
	choices  map[int]*chatChoiceState
	envelope map[string]any // the latest chunk, for chunks this code has to make up
}

func (s *Server) proxyChatSSE(w http.ResponseWriter, resp *http.Response, path string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.logger.Error("response writer does not support flushing; cannot stream SSE")
		writeAPIError(w, http.StatusInternalServerError, "api_error", "proxy cannot stream this response")
		return
	}
	copyHeader(w.Header(), resp.Header)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	flusher.Flush()
	// Every chunk from the provider gives one to the agent, an empty one
	// while arguments are held, so no keep-alive (see keepAliveWriter) is
	// needed here. The provider's own are passed on.
	comment := func(line string) {
		_, _ = io.WriteString(w, line+"\n\n")
		flusher.Flush()
	}

	cs := &chatStream{s: s, w: w, flusher: flusher, path: path, choices: map[int]*chatChoiceState{}}
	reader := bufio.NewReader(resp.Body)
	for {
		event, data, ok, err := readSSEFrame(reader, comment)
		if err != nil {
			s.logSSEReadError(err)
			cs.flushAll()
			s.abortBrokenStream(w, flusher, err, path, false)
			return
		}
		if !ok {
			cs.flushAll()
			return
		}
		if sseDebugTrace {
			fmt.Fprintf(os.Stderr, "DEBUG-IN event=%q data=%q\n", event, data)
		}
		s.debug.FullSSEFrame(path, "upstream", event, data)
		if strings.TrimSpace(data) == "[DONE]" {
			// [DONE] is the end of the stream. Clients such as OpenCode
			// close the connection on it, so reading on, for an end of
			// the body the client no longer waits for, only turned their
			// normal hang-up into a logged error.
			cs.flushAll()
			cs.write(event, data)
			return
		}
		cs.chunk(event, data)
	}
}

// chunk handles one data frame.
func (cs *chatStream) chunk(event, data string) {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.UseNumber() // keep ids and timestamps exactly as sent
	var evt map[string]any
	if err := dec.Decode(&evt); err != nil {
		cs.write(event, data)
		return
	}
	cs.envelope = evt
	choices, _ := evt["choices"].([]any)
	if len(choices) == 0 {
		// The usage chunk, or an error object. A choice that never got a
		// finish_reason is flushed first, so its held text is not lost
		// behind the end of the stream.
		if _, isErr := evt["error"]; isErr {
			cs.flushAll()
			data = string(jsonwalk.DetokenizeChatResponse([]byte(data), cs.s.engine.Detokenize))
		}
		cs.write(event, data)
		return
	}
	changed := false
	if e, ok := evt["error"].(map[string]any); ok && cs.restoreAll(e) {
		changed = true
	}
	var before []any
	for _, c := range choices {
		choice, _ := c.(map[string]any)
		if choice == nil {
			continue
		}
		ch, pre := cs.choiceDelta(choice)
		if ch {
			changed = true
		}
		if pre != nil {
			before = append(before, map[string]any{"index": choice["index"], "delta": pre, "finish_reason": nil})
		}
	}
	if len(before) > 0 {
		cs.writeMadeUp(before)
	}
	if !changed {
		cs.write(event, data)
		return
	}
	cs.writeJSON(event, evt)
}

// choiceDelta rewrites one choice's delta in place: text gets only what
// is safe to release, restored; tool-call arguments are taken out and
// held; and on the choice's finish everything held goes back in. It
// reports whether it changed anything.
//
// pre, when not nil, is a delta to send in a chunk of its own before this
// one: the held tail of every text field this delta has moved on from.
// When a stream switches from reasoning to the answer, or from the answer
// to a tool call, the text held at the end of the earlier field is
// complete, and has to reach the client before what follows it, not at
// the choice's finish.
func (cs *chatStream) choiceDelta(choice map[string]any) (changed bool, pre map[string]any) {
	idx := jsonIndex(choice["index"])
	delta, _ := choice["delta"].(map[string]any)
	// Only a reason ends the choice: some servers send an empty string,
	// rather than null, on every chunk before the last.
	reason, _ := choice["finish_reason"].(string)
	finishing := reason != ""
	st := cs.choices[idx]
	if delta == nil && !finishing {
		return false, nil
	}
	if st == nil {
		st = &chatChoiceState{text: map[string][]byte{}, whole: map[string]*wholeText{}, tools: map[int]*chatToolState{}, details: map[detailKey]*detailState{}}
		cs.choices[idx] = st
	}
	if delta == nil {
		delta = map[string]any{}
	}

	if !finishing {
		moving := false
		if calls, ok := delta["tool_calls"].([]any); ok && len(calls) > 0 {
			moving = true
		}
		for _, f := range chatTextFields {
			if v, ok := delta[f].(string); ok && v != "" {
				moving = true
			}
		}
		for _, f := range chatTextFields {
			if v, _ := delta[f].(string); v != "" || len(st.text[f]) == 0 || !moving {
				continue
			}
			if pre == nil {
				pre = map[string]any{}
			}
			pre[f] = cs.restore(st, f, st.text[f])
			st.text[f] = nil
		}
	}

	if notes, ok := delta["annotations"].([]any); ok && cs.restoreAll(notes) {
		changed = true // web citations; each comes whole
	}
	items, _ := delta["reasoning_details"].([]any)
	if len(st.details) > 0 || len(items) > 0 {
		// What a part still holds comes before the next part, and before
		// the answer.
		next := len(items) > 0
		for _, f := range []string{"content", "tool_calls", "refusal"} {
			if v, ok := delta[f]; ok && v != nil && v != "" {
				next = true
			}
		}
		if !next && !finishing {
			// nothing follows yet
		} else if rest := cs.releaseDetails(st, items); len(rest) > 0 {
			if pre == nil {
				pre = map[string]any{}
			}
			pre["reasoning_details"] = rest
		}
		if cs.detailItems(st, items) {
			changed = true
		}
		if finishing {
			if rest := cs.releaseDetails(st, nil); len(rest) > 0 {
				changed = true
				delta["reasoning_details"] = append(items, rest...)
			}
		}
	}

	// A list as content has its own code; a string goes on below as always.
	if parts, ok := delta["content"].([]any); ok {
		kept, ch := cs.contentParts(st, parts, finishing)
		if ch {
			changed = true
			delta["content"] = kept
			if len(kept) == 0 {
				delete(delta, "content") // all of it is held back for now
			}
		}
	}
	if len(st.text[thinkingPart]) > 0 && (finishing || beginsAnswer(delta)) {
		if pre == nil {
			pre = map[string]any{}
		}
		pre["content"] = []any{cs.restThinking(st)}
	}

	for _, f := range chatTextFields {
		piece, isText := delta[f].(string)
		if !isText && (!finishing || len(st.text[f]) == 0) {
			continue
		}
		buf := append(st.text[f], piece...)
		n := len(buf)
		if !finishing {
			n = cs.flushLen(buf)
		}
		out := cs.restore(st, f, buf[:n])
		st.text[f] = append([]byte(nil), buf[n:]...)
		if isText && out == piece {
			continue
		}
		changed = true
		if out == "" {
			delete(delta, f) // all of it is held back for now
		} else {
			delta[f] = out
		}
	}

	if calls, ok := delta["tool_calls"].([]any); ok {
		kept := make([]any, 0, len(calls))
		for _, c := range calls {
			call, _ := c.(map[string]any)
			if call == nil {
				kept = append(kept, c)
				continue
			}
			if done := cs.replacedCall(st, call); done != nil {
				changed = true
				kept = append(kept, done)
			}
			if cs.holdArguments(st, call) {
				changed = true
				fn, _ := call["function"].(map[string]any)
				if _, hasArgs := fn["arguments"]; !hasArgs && !hasToolHeader(call) {
					continue // it carried only an argument fragment, now held
				}
			}
			kept = append(kept, call)
		}
		if len(kept) == 0 {
			delete(delta, "tool_calls")
		} else {
			delta["tool_calls"] = kept
		}
	}

	if fc, ok := delta["function_call"].(map[string]any); ok && cs.holdArguments(st, functionCallAsTool(fc)) {
		changed = true
		if len(fc) == 0 {
			delete(delta, "function_call")
		}
	}

	if finishing {
		if cs.releaseInto(st, delta) {
			changed = true
		}
		cs.save(st)
		delete(cs.choices, idx)
	}
	if changed {
		choice["delta"] = delta
	}
	return changed, pre
}

// replacedCall returns the held arguments of the call that call takes the
// index of, or nil. Some servers send every call of a turn under index 0
// and tell them apart by id alone; held together, two calls' arguments
// came out as one.
func (cs *chatStream) replacedCall(st *chatChoiceState, call map[string]any) any {
	id, _ := call["id"].(string)
	if _, ok := call["index"]; !ok || id == "" {
		return nil
	}
	ti := jsonIndex(call["index"])
	ts := st.tools[ti]
	if ts == nil {
		st.tools[ti] = &chatToolState{id: id}
		return nil
	}
	if ts.id == "" || ts.id == id {
		ts.id = id
		return nil
	}
	done := cs.releaseCall(ti, ts)
	st.tools[ti] = &chatToolState{id: id}
	return done
}

// holdArguments moves a tool-call delta's argument fragment into st: a
// function call's arguments (JSON text) or a custom tool call's input
// (plain text). It reports whether the delta changed.
func (cs *chatStream) holdArguments(st *chatChoiceState, call map[string]any) bool {
	field, custom := "arguments", false
	fn, _ := call["function"].(map[string]any)
	frag, ok := fn["arguments"].(string)
	if ok && frag == "" {
		return false // nothing to hold; "" tells the client the call has begun
	}
	if !ok {
		fn, _ = call["custom"].(map[string]any)
		if frag, ok = fn["input"].(string); !ok {
			return false
		}
		field, custom = "input", true
	}
	restore := func(s string) string {
		if custom {
			return cs.s.engine.Detokenize(s)
		}
		return jsonwalk.DetokenizeJSONText(s, cs.s.engine.Detokenize)
	}
	if _, ok := call["index"]; !ok {
		// Without an index there is no telling which call a later fragment
		// belongs to, so nothing is held. Servers that leave the index out
		// send each call whole in one delta, which is restored in place; a
		// partial fragment is restored as plain text, as best it can be.
		restored := restore(frag)
		if restored == frag {
			return false
		}
		fn[field] = restored
		return true
	}
	ti := jsonIndex(call["index"])
	ts := st.tools[ti]
	if ts == nil {
		ts = &chatToolState{}
		st.tools[ti] = ts
	}
	ts.custom = custom
	if ts.overflowed {
		return false // past the cap: fragments go through as they come
	}
	ts.args.WriteString(frag)
	if int64(ts.args.Len()) > cs.s.maxBodyBytes {
		// The same cap and the same fail-open choice as a tool_use input
		// in proxySSE: send what is held unrestored, and pass the rest
		// through as it arrives.
		cs.s.logger.Error("tool call arguments exceeded the proxy's size limit mid-stream; forwarding them without detokenizing",
			"max", cs.s.maxBodyBytes, "index", ti, "path", cs.path)
		ts.overflowed = true
		fn[field] = ts.args.String()
		ts.args.Reset()
		return true
	}
	delete(fn, field)
	return true
}

// functionCallIndex is the index under which the arguments of a function_call
// are held, the one call of an answer in the form before tool_calls.
const functionCallIndex = -1

// functionCallAsTool gives a function_call delta the form of a tool call.
func functionCallAsTool(fc map[string]any) map[string]any {
	return map[string]any{"index": json.Number(strconv.Itoa(functionCallIndex)), "function": fc}
}

// releaseInto puts all held arguments into delta, and reports whether there
// were any.
func (cs *chatStream) releaseInto(st *chatChoiceState, delta map[string]any) bool {
	released := cs.releaseArguments(st)
	if len(released) == 0 {
		return false
	}
	if first, _ := released[0].(map[string]any); first["index"] == functionCallIndex {
		held, _ := first["function"].(map[string]any)
		if fc, ok := delta["function_call"].(map[string]any); ok {
			maps.Copy(fc, held)
		} else {
			delta["function_call"] = held
		}
		released = released[1:]
	}
	if len(released) > 0 {
		existing, _ := delta["tool_calls"].([]any)
		delta["tool_calls"] = append(existing, released...)
	}
	return true
}

// releaseArguments returns a tool-call delta per held call, carrying its
// whole arguments restored, in index order, and forgets them.
func (cs *chatStream) releaseArguments(st *chatChoiceState) []any {
	var out []any
	for _, ti := range slices.Sorted(maps.Keys(st.tools)) {
		ts := st.tools[ti]
		delete(st.tools, ti)
		if call := cs.releaseCall(ti, ts); call != nil {
			out = append(out, call)
		}
	}
	return out
}

func (cs *chatStream) releaseCall(ti int, ts *chatToolState) any {
	switch {
	case ts.overflowed || ts.args.Len() == 0:
		return nil
	case ts.custom:
		input := cs.s.engine.Detokenize(ts.args.String())
		cs.s.saveReply(input, ts.args.String())
		return map[string]any{"index": ti, "custom": map[string]any{"input": input}}
	}
	args := jsonwalk.DetokenizeJSONText(ts.args.String(), cs.s.engine.Detokenize)
	jsonwalk.SaveArguments(args, ts.args.String(), cs.s.saveReply)
	return map[string]any{"index": ti, "function": map[string]any{"arguments": args}}
}

// flushAll releases everything still held, for a stream that ends without
// finishing every choice: cut off, or ended by an error. It sends one
// made-up chunk per choice, shaped like the last real chunk.
func (cs *chatStream) flushAll() {
	if len(cs.choices) == 0 {
		return
	}
	for _, idx := range slices.Sorted(maps.Keys(cs.choices)) {
		st := cs.choices[idx]
		delta := map[string]any{}
		for _, f := range chatTextFields {
			if len(st.text[f]) > 0 {
				delta[f] = cs.restore(st, f, st.text[f])
			}
		}
		if len(st.text[thinkingPart]) > 0 {
			cs.writeMadeUp([]any{map[string]any{"index": idx, "delta": map[string]any{"content": []any{cs.restThinking(st)}}, "finish_reason": nil}})
		}
		if rest := cs.releaseDetails(st, nil); len(rest) > 0 {
			delta["reasoning_details"] = rest
		}
		cs.releaseInto(st, delta)
		cs.save(st)
		delete(cs.choices, idx)
		if len(delta) == 0 {
			continue
		}
		cs.writeMadeUp([]any{map[string]any{"index": idx, "delta": delta, "finish_reason": nil}})
	}
}

// writeMadeUp sends a chunk this code makes up, carrying choices, shaped
// like the latest real chunk.
func (cs *chatStream) writeMadeUp(choices []any) {
	evt := map[string]any{}
	for _, k := range []string{"id", "object", "created", "model", "system_fingerprint"} {
		if v, ok := cs.envelope[k]; ok {
			evt[k] = v
		}
	}
	evt["choices"] = choices
	cs.writeJSON("", evt)
}

// flushLen is how much of buf can be released now: the smaller of what
// the engine's SafeFlushPoint and textFlushBoundary allow, as in proxySSE.
func (cs *chatStream) flushLen(buf []byte) int {
	n := cs.s.engine.SafeFlushPoint(buf)
	if b := textFlushBoundary(buf); b < n {
		n = cs.s.engine.KeepWholeSpans(buf, b)
	}
	return n
}

func (cs *chatStream) write(event, data string) {
	writeSSEFrame(cs.w, event, data)
	cs.flusher.Flush()
}

func (cs *chatStream) writeJSON(event string, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		cs.s.logger.Error("marshal rebuilt chat completion chunk", "err", err)
		return
	}
	data := strings.TrimSuffix(b.String(), "\n")
	cs.s.debug.FullSSEFrame(cs.path, "client", event, data)
	cs.write(event, data)
}

// hasToolHeader reports whether a tool-call delta carries more than an
// argument fragment: an id, a type, or a function name.
func hasToolHeader(call map[string]any) bool {
	if _, ok := call["id"]; ok {
		return true
	}
	if _, ok := call["type"]; ok {
		return true
	}
	fn, _ := call["function"].(map[string]any)
	_, ok := fn["name"]
	return ok
}

// jsonIndex reads an "index" decoded with UseNumber; a missing or odd one
// reads as 0, the only index a single-choice stream uses.
func jsonIndex(v any) int {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	}
	return 0
}
