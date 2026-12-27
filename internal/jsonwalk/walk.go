// Package jsonwalk locates and surgically rewrites the content-carrying
// string fields inside an Anthropic Messages API request or response
// body (system prompt, message text, tool_result content, tool_use
// input), or an OpenAI Chat Completions one (see chat.go), leaving every
// other byte (key order, protocol fields, unrelated values) untouched.
// Byte preservation matters here for a concrete reason: reserializing
// the whole body through a generic decode/re-encode (e.g. into
// map[string]any) does not preserve JSON key order, and prompt caches
// (Claude Code's cache breakpoints, and the implicit prefix caches of
// Chat Completions providers) are a prefix match keyed on exact bytes, so
// an incidental key reordering downstream of a redacted field would
// silently invalidate caching for everything after it.
package jsonwalk

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// skipBlockTypes are content block types this walker deliberately never
// touches.
//
//   - redacted_thinking is encrypted by the API. (A signed "thinking"
//     block is not here, but its text cannot be edited either; see
//     originals in replies.go.)
//   - server_tool_use and the *_tool_result types below it are
//     server-executed: web search/fetch, code execution, and tool
//     search all run on Anthropic's own infrastructure and never touch
//     local real client data, so there's nothing here to protect.
//   - Images are binary/base64 payloads, not text.
//
// Documents are not here: their title and context are text, and so is a
// plain-text or content-block source, so they get their own routing (see
// documentPaths). Only a document's binary data passes unscanned.
//
// mcp_tool_use / mcp_tool_result are deliberately NOT here: unlike the
// server-executed tools above, an MCP server is local infrastructure the
// operator controls (a database query tool, an internal API client, a
// custom pentest tool exposed via MCP) and its results are exactly the
// kind of real client data this whole proxy exists to keep off the
// wire. They're routed the same as tool_use/tool_result instead (see
// collectBlockArrayPaths); treating them as "skip" here would mean
// their entire content reaches the model completely unredacted.
var skipBlockTypes = map[string]bool{
	"redacted_thinking":                      true,
	"server_tool_use":                        true,
	"web_search_tool_result":                 true,
	"web_fetch_tool_result":                  true,
	"code_execution_tool_result":             true,
	"bash_code_execution_tool_result":        true,
	"text_editor_code_execution_tool_result": true,
	"tool_search_tool_result":                true,
	"image":                                  true,
	"container_upload":                       true,
}

// Tokenize walks raw (a Messages API request body) and replaces every
// content-carrying string with tf(original). Fails closed: if tf errors
// for any string, Tokenize returns that error and no output, and callers
// must not forward a request after an error here, since that could mean
// real PII reaching the model un-redacted.
//
// Also fails closed on raw itself not being valid JSON. gjson (which
// collectPaths and apply are both built on) is a lenient, non-validating
// parser: Get on malformed JSON doesn't error, it just returns a
// zero-value Result, so collectPaths silently finds zero paths and
// apply's loop over those zero paths returns raw byte-for-byte
// unchanged with a nil error. Without this explicit check up front, a
// request body that happens not to be well-formed JSON (a client bug, a
// truncated/corrupted body, a body deliberately crafted to probe this
// exact gap) would sail through this function looking like a completely
// successful, no-op tokenize (the caller has no way to distinguish
// that from "valid JSON containing nothing to redact"), and whatever
// real PII the malformed body actually contained reaches the model
// completely unredacted: a malformed-JSON body containing an
// AWS-key-shaped string would be forwarded upstream byte-for-byte
// identical to the input.
func Tokenize(raw []byte, tf func(string) (string, error)) ([]byte, error) {
	return tokenize(raw, tf, nil)
}

func tokenize(raw []byte, tf func(string) (string, error), field FieldTransform) ([]byte, error) {
	if err := checkBody(raw); err != nil {
		return nil, err
	}
	paths, inputPaths, unknownType := collectPaths(raw)
	if unknownType != "" {
		return nil, shapeErrorf("request body contains an unrecognized content block type %q; blocking rather than risking unredacted content reaching the model", unknownType)
	}
	// Claude Code writes its reminders into user messages. Inside a tool's
	// result or a tool call's input nothing vouches for the tag: a web
	// page or a file on a target can hold one, so those are scanned whole.
	var own, tool []string
	for _, p := range paths {
		if toolResultPathRe.MatchString(p) {
			tool = append(tool, p)
		} else {
			own = append(own, p)
		}
	}
	out, err := apply(raw, own, nil, protectSystemReminders(tf))
	if err != nil {
		return nil, err
	}
	// Each pass only replaces values, so these paths still hold.
	if field != nil {
		if out, err = tokenizeNamedObjects(out, inputPaths, field); err != nil {
			return nil, err
		}
	}
	return apply(out, tool, inputPaths, tf)
}

// toolResultPathRe matches the path of a string inside a content block's
// own content: a tool result's.
var toolResultPathRe = regexp.MustCompile(`(?:^|\.)messages\.(?:\d+\.)?content\.(?:\d+\.)?content(?:\.|$)`)

// ShapeError is a request refused for its shape: invalid JSON or UTF-8,
// a duplicate key, or a field or block type a walker does not know. Its
// message names the structure: field names, positions, and the key or
// type value that was not recognized, which comes from the request. The
// proxy passes it back to the client that sent it, which has that text
// already; it is not sent upstream, and if the client sends it back as
// history it is redacted like any other text.
type ShapeError struct{ msg string }

func (e *ShapeError) Error() string { return e.msg }

func shapeErrorf(format string, args ...any) error {
	return &ShapeError{msg: fmt.Sprintf(format, args...)}
}

// checkBody holds the checks every request body must pass before any
// walker reads it, whatever its API shape (see Tokenize and TokenizeChat).
func checkBody(raw []byte) error {
	if !gjson.ValidBytes(raw) {
		return shapeErrorf("request body is not valid JSON")
	}
	// Every API this proxy serves takes a JSON object. A body that is a
	// bare string, number or array has no field the walkers read, so it
	// would go upstream unscanned.
	if !gjson.ParseBytes(raw).IsObject() {
		return shapeErrorf("request body is not a JSON object")
	}
	// gjson.ValidBytes only checks JSON structure -- it does not reject
	// invalid UTF-8 sitting inside a string value. A detector that
	// slices a byte span straight out of raw (as most do) would then
	// store that invalid byte sequence verbatim as a token's real
	// value, corrupting whatever otherwise-valid-UTF-8 text it later
	// gets substituted back into on detokenize. Blocking here keeps
	// this in the same "can't safely reason about this input" category
	// as the duplicate-key check below and each walker's own
	// unrecognized-shape check, rather than silently risking corrupted
	// output.
	if !utf8.Valid(raw) {
		return shapeErrorf("request body contains invalid UTF-8")
	}
	if dup, found, err := findDuplicateKey(raw); err != nil {
		return fmt.Errorf("checking for duplicate JSON keys: %w", err)
	} else if found {
		return shapeErrorf("request body contains a duplicate JSON key %q; blocking rather than risking the redactor and the real API server resolving it to two different values", dup)
	}
	return nil
}

// systemReminderPattern matches Claude Code's own harness-injected
// <system-reminder>...</system-reminder> blocks -- the same wrapper
// visible around the environment context (userEmail, currentDate, agent
// listings, etc.) injected into this very conversation's own messages.
// Unlike the top-level "system" field, this content is interleaved
// inline inside message strings that also legitimately carry real
// user/client text, so it can't be excluded at the field level -- it
// needs span-level handling within the string instead.
var systemReminderPattern = regexp.MustCompile(`(?s)<system-reminder>.*?</system-reminder>`)

// knownFixedReminderPrefixes are the openers of reminders that Claude Code
// writes word for word and that carry nothing of the user's: plan-mode
// notices and the token counter. Every other reminder is scanned like
// ordinary text, one that Claude Code adds in future too. The lists of
// skills and agents were here once, but they hold the names and
// descriptions from the user's own files.
var knownFixedReminderPrefixes = []string{
	"<total_tokens>",
	"## Auto Mode Active",
	"## Exited Plan Mode",
}

// environmentContextPrefix marks the one reminder shape that bundles
// BOTH fixed harness facts (userEmail, currentDate, ...) AND genuinely
// user-authored content (claudeMd -- the project's own CLAUDE.md file
// contents) in a single block, separated by "# <name>" section headers.
// A real leak found live: this whole block used to be protected as one
// unit, which meant a CLAUDE.md containing real engagement-specific
// notes (methodology, scope, findings-in-progress -- exactly the kind
// of content operators write there) reached the model completely
// unscanned, every single turn, for the life of the conversation.
const environmentContextPrefix = "As you answer the user's questions, you can use the following context:\n"

// scannableContextSections are the named sections within the
// environment-context reminder (see environmentContextPrefix) known to
// carry real, operator-authored content, and so scanned like ordinary
// text. Every OTHER named section -- userEmail, currentDate, and
// anything Claude Code adds to this wrapper in the future -- stays
// protected by default. That's the opposite default from
// knownFixedReminderPrefixes above, deliberately: this wrapper's own
// stated purpose ("the following context") is bundling fixed
// Anthropic-injected identity/environment facts, so an unrecognized
// section here is far more likely to be another fact like userEmail
// than a second source of real file content -- protecting by default is
// the better call specifically within this one wrapper.
//
// gitStatus is the snapshot Claude Code takes at the start of a
// conversation: current branch, git user, changed files and recent
// commit subjects. On an engagement those name the client as readily as
// CLAUDE.md does ("acme-bank.com-pentest", "Add notes for the 10.1.2.3
// portal test"), and the section went out unscanned on every request.
var scannableContextSections = map[string]bool{
	"claudeMd":  true,
	"gitStatus": true,
}

var contextSectionHeaderRe = regexp.MustCompile(`(?m)^# (\S+)\n`)

// knownContextSections are the section names Claude Code itself writes
// into the environment-context reminder. Inside a scanned section
// (CLAUDE.md, git status), a "# Name" line ends the section only when
// Name is one of these: CLAUDE.md files have their own one-word headings
// ("# Scope", "# Credentials"), and taking those for a new, protected
// section left the rest of the file unscanned.
var knownContextSections = map[string]bool{
	"claudeMd":    true,
	"gitStatus":   true,
	"userEmail":   true,
	"currentDate": true,
}

// contextSections returns the header matches of contextSectionHeaderRe
// in body that start a new section, dropping a header inside a scanned
// section unless it names a known section.
func contextSections(body string) [][]int {
	var out [][]int
	inScanned := false
	for _, h := range contextSectionHeaderRe.FindAllStringSubmatchIndex(body, -1) {
		name := body[h[2]:h[3]]
		if inScanned && !knownContextSections[name] {
			continue
		}
		out = append(out, h)
		inScanned = scannableContextSections[name]
	}
	return out
}

// protectSystemReminders wraps tf so it applies correctly across every
// <system-reminder>...</system-reminder> span found in s: verbatim
// protection for known-fixed boilerplate, selective per-section handling
// for the environment-context wrapper, and full scanning (same as
// ordinary surrounding text) for everything else -- see this file's
// three doc comments above for exactly which shape gets which treatment
// and why.
func protectSystemReminders(tf func(string) (string, error)) func(string) (string, error) {
	return func(s string) (string, error) {
		locs := systemReminderPattern.FindAllStringIndex(s, -1)
		if locs == nil {
			return tf(s)
		}
		transformSegment := func(seg string) (string, error) {
			if seg == "" {
				return "", nil
			}
			return tf(seg)
		}
		var b strings.Builder
		last := 0
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			transformed, err := transformSegment(s[last:start])
			if err != nil {
				return "", err
			}
			b.WriteString(transformed)
			reminder, err := handleSystemReminder(s[start:end], tf)
			if err != nil {
				return "", err
			}
			b.WriteString(reminder)
			last = end
		}
		tail, err := transformSegment(s[last:])
		if err != nil {
			return "", err
		}
		b.WriteString(tail)
		return b.String(), nil
	}
}

// handleSystemReminder decides how to treat ONE <system-reminder>...
// </system-reminder> span (including its own tags) and returns the
// resulting text -- see protectSystemReminders' doc comment for the
// three possible outcomes.
func handleSystemReminder(reminder string, tf func(string) (string, error)) (string, error) {
	body := strings.TrimSuffix(strings.TrimPrefix(reminder, "<system-reminder>"), "</system-reminder>")
	trimmed := strings.TrimLeft(body, "\n")

	for _, prefix := range knownFixedReminderPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return reminder, nil // verbatim -- known fixed boilerplate
		}
	}

	if strings.HasPrefix(trimmed, environmentContextPrefix) {
		scanned, err := scanEnvironmentContext(body, tf)
		if err != nil {
			return "", err
		}
		return "<system-reminder>" + scanned + "</system-reminder>", nil
	}

	// Default: an unrecognized shape (including a tool-call-input/result
	// replay -- see environmentContextPrefix's doc comment for the real
	// leak this covers) is scanned like ordinary text, not protected.
	scanned, err := tf(body)
	if err != nil {
		return "", err
	}
	return "<system-reminder>" + scanned + "</system-reminder>", nil
}

// scanEnvironmentContext splits an environment-context reminder body
// into its "# <name>" sections and scans only the ones in
// scannableContextSections, leaving every other section -- including
// the intro line and anything trailing the last section -- untouched.
func scanEnvironmentContext(body string, tf func(string) (string, error)) (string, error) {
	headers := contextSections(body)
	if headers == nil {
		return body, nil // no named sections found -- nothing to selectively scan
	}
	var b strings.Builder
	b.WriteString(body[:headers[0][0]]) // intro line before the first "# name" header
	for i, h := range headers {
		headerStart, headerEnd := h[0], h[1]
		name := body[h[2]:h[3]]
		sectionEnd := len(body)
		if i+1 < len(headers) {
			sectionEnd = headers[i+1][0]
		}
		b.WriteString(body[headerStart:headerEnd]) // the "# name\n" header line itself
		content := body[headerEnd:sectionEnd]
		if scannableContextSections[name] {
			scanned, err := tf(content)
			if err != nil {
				return "", err
			}
			b.WriteString(scanned)
		} else {
			b.WriteString(content)
		}
	}
	return b.String(), nil
}

// Detokenize walks raw (a full non-streaming Messages API response body,
// whose content lives in a top-level "content" array rather than
// "messages") and replaces every content-carrying string with
// tf(original). For streaming (SSE) responses, callers reconstruct one
// content block at a time from buffered deltas and should call
// redact.Engine.Detokenize directly on that block's known text/input
// field rather than going through this walker; the block type is
// already known at that point, so a generic walk adds nothing. tf has no
// error return: per
// redact.Engine.Detokenize's fail-open policy, an unrecognized token
// passes through as literal text rather than erroring. If the walk
// itself hits a structural problem (should not happen against
// Anthropic's own response shape), Detokenize returns raw unchanged
// rather than a partially-rewritten body; the safe failure direction on
// this path is "Claude Code sees a token it can't resolve," never a
// corrupted response.
func Detokenize(raw []byte, tf func(string) string) []byte {
	// unrecognized block type deliberately ignored here -- see this
	// function's own doc comment on why the response direction fails
	// open (a token left unresolved), unlike Tokenize's request-direction
	// hard failure on the same signal.
	paths, inputPaths, _ := collectPaths(raw)
	out, err := apply(raw, paths, inputPaths, func(s string) (string, error) {
		return tf(s), nil
	})
	if err != nil {
		return raw
	}
	return out
}

// jsonEncodeString JSON-encodes s exactly the way sjson.SetBytes does
// (see its appendStringify/mustMarshalString in sjson.go): a string
// containing only printable ASCII with no quote, backslash, or control
// character is wrapped in quotes and copied verbatim -- notably NOT
// HTML-escaping "<", ">", or "&" -- while anything else (any non-ASCII
// byte, a quote, a backslash, or a control character) goes through
// encoding/json.Marshal, whose default output (including that same
// HTML-escaping) matches sjson's own fallback exactly. Matching this
// byte-for-byte, rather than calling json.Marshal unconditionally, is
// what keeps apply's fast path and applyPerPath's sjson.SetBytes-based
// slow-path fallback provably interchangeable for the SAME input --
// found to diverge on exactly this point (a changed value containing
// "<", ">", or "&" but nothing else requiring escaping) by
// FuzzApplyFastSlowPathAgreement, the property TestApply_
// FastPathVerifiedAgainstSlowPath already pins by hand.
func jsonEncodeString(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > 0x7f || s[i] == '"' || s[i] == '\\' {
			return json.Marshal(s)
		}
	}
	buf := make([]byte, 0, len(s)+2)
	buf = append(buf, '"')
	buf = append(buf, s...)
	buf = append(buf, '"')
	return buf, nil
}

// apply reads each path's current value from the ORIGINAL parse of raw,
// transforms it, and splices every changed value back into raw in ONE
// pass, rather than one full-document sjson.SetBytes rewrite per path.
// sjson.Set has to re-scan from the start of the document to locate
// each path, so calling it once per path was effectively O(paths) full-
// document rewrites, quadratic in the number of redacted strings for
// a body whose size grows with that count, which a large but realistic
// tool result (a few thousand hosts in a scan result, say) turns into
// several seconds to tens of seconds of pure redaction latency. Reading
// against the original parse (rather than the progressively-mutated
// output) is safe because every change here is a pure value replacement
// (no array insertion or deletion), so paths, and the byte offsets
// read from the original parse, stay valid throughout.
//
// The splice itself trusts gjson.Result's Index/Raw fields (byte offset
// and exact original text of the matched value) to locate each change
// directly in raw, rather than re-deriving it from the path, and it's reliable
// across nested objects/arrays, escaped characters, and multi-byte
// Unicode content for every path shape this package produces. Index is
// documented as 0 when gjson couldn't report an
// offset; combined with a slice-equality check against Raw, that's
// treated as "don't trust this" rather than "assume 0"; an incorrect
// offset here would silently corrupt a byte range instead of merely
// costing time, a strictly worse failure than falling back to the
// slower-but-unconditionally-correct per-path implementation for the
// whole call. See TestApply_FastPathVerifiedAgainstSlowPath for the
// property this leans on: the two implementations must always agree.
// apply also takes inputPaths, the whole "input" object of every
// tool_use/mcp_tool_use block (see collectPaths), and redacts each ONE
// as a self-contained unit via redactValue (both its object keys and its
// values, recursively), splicing the result in as raw JSON rather than
// as a single re-encoded string leaf.
func apply(raw []byte, paths []string, inputPaths []string, tf func(string) (string, error)) ([]byte, error) {
	root := gjson.ParseBytes(raw)
	type change struct {
		start, end int
		newVal     string
		raw        bool // newVal is already valid JSON text; splice verbatim, don't re-encode as a string
	}
	var changes []change
	get := newSubtreeGetter(raw, root)
	for _, p := range paths {
		r := get(p)
		orig := r.String()
		newVal, err := tf(orig)
		if err != nil {
			return nil, fmt.Errorf("transform %s: %w", p, err)
		}
		if newVal == orig {
			continue // skip a no-op write so byte layout stays maximally stable
		}
		start, end := r.Index, r.Index+len(r.Raw)
		if start <= 0 || end > len(raw) || string(raw[start:end]) != r.Raw {
			return applyPerPath(raw, paths, inputPaths, tf)
		}
		changes = append(changes, change{start: start, end: end, newVal: newVal})
	}
	for _, ip := range inputPaths {
		r := get(ip)
		newRaw, err := redactValue(r, tf)
		if err != nil {
			return nil, fmt.Errorf("transform %s: %w", ip, err)
		}
		if newRaw == r.Raw {
			continue // nothing in this input needed redaction -- byte layout stays maximally stable
		}
		start, end := r.Index, r.Index+len(r.Raw)
		if start <= 0 || end > len(raw) || string(raw[start:end]) != r.Raw {
			return applyPerPath(raw, paths, inputPaths, tf)
		}
		changes = append(changes, change{start: start, end: end, newVal: newRaw, raw: true})
	}
	if len(changes) == 0 {
		return raw, nil
	}

	slices.SortFunc(changes, func(a, b change) int { return cmp.Compare(a.start, b.start) })
	out := make([]byte, 0, len(raw)+16*len(changes))
	last := 0
	for _, c := range changes {
		out = append(out, raw[last:c.start]...)
		if c.raw {
			out = append(out, c.newVal...)
		} else {
			encoded, err := jsonEncodeString(c.newVal)
			if err != nil {
				return nil, fmt.Errorf("encode replacement: %w", err)
			}
			out = append(out, encoded...)
		}
		last = c.end
	}
	out = append(out, raw[last:]...)
	return out, nil
}

// newSubtreeGetter returns a lookup equivalent to root.Get(path), with
// Index an offset into raw, that is fast for many paths in one document.
// root.Get reads the document from its start for every path, so looking
// up each message of a long conversation took time in the square of its
// length. Here each array on the way is read once, and its elements kept.
func newSubtreeGetter(raw []byte, root gjson.Result) func(path string) gjson.Result {
	// subtree is a value on the way to a path, with raw's offset of it.
	type subtree struct {
		v     gjson.Result
		elems []gjson.Result // of an array, once one was asked for
	}
	// placed sets r's offset, if the bytes confirm one. gjson reports a
	// nested result's offset relative to the whole document (it adds the
	// parent's own); an older version reported it relative to the parent.
	placed := func(r gjson.Result, parent int) (gjson.Result, bool) {
		if r.Raw == "" {
			return r, false
		}
		if matchesAt(raw, r.Index, r.Raw) {
			return r, true
		}
		if matchesAt(raw, parent+r.Index, r.Raw) {
			r.Index += parent
			return r, true
		}
		return r, false
	}
	known := map[string]*subtree{}
	// find returns the value at a path of plain keys and array positions,
	// or nil if there is none or its offset is not certain.
	var find func(path string) *subtree
	find = func(path string) *subtree {
		if n, ok := known[path]; ok {
			return n
		}
		known[path] = nil
		var r gjson.Result
		at := 0
		dot := strings.LastIndexByte(path, '.')
		if dot < 0 {
			r = root.Get(path)
		} else {
			parent := find(path[:dot])
			if parent == nil {
				return nil
			}
			key := path[dot+1:]
			at = parent.v.Index
			if n, err := strconv.Atoi(key); err == nil && parent.v.IsArray() && strconv.Itoa(n) == key {
				if parent.elems == nil {
					parent.v.ForEach(func(_, e gjson.Result) bool {
						parent.elems = append(parent.elems, e)
						return true
					})
				}
				if n < 0 || n >= len(parent.elems) {
					return nil
				}
				r = parent.elems[n]
			} else {
				r = parent.v.Get(key)
			}
		}
		if r, ok := placed(r, at); ok {
			known[path] = &subtree{v: r}
		}
		return known[path]
	}
	return func(path string) gjson.Result {
		// The part before the first key with a character that gjson reads
		// in its own way is looked up here, the rest by gjson.
		plain := len(path)
		if i := strings.IndexAny(path, `\*?|#@!{}[]()=<>%"'`+"`"); i >= 0 {
			plain = strings.LastIndexByte(path[:i], '.')
		}
		if plain <= 0 {
			return root.Get(path)
		}
		n := find(path[:plain])
		if n == nil {
			return root.Get(path)
		}
		if plain == len(path) {
			return n.v
		}
		if r, ok := placed(n.v.Get(path[plain+1:]), n.v.Index); ok {
			return r
		}
		return root.Get(path)
	}
}

func matchesAt(raw []byte, at int, want string) bool {
	return at > 0 && at+len(want) <= len(raw) && string(raw[at:at+len(want)]) == want
}

// applyPerPath is apply's fallback: leaf paths go through the original
// one-sjson.SetBytes-call-per-path implementation, correct regardless of
// whether gjson can report reliable byte offsets for a given path (it
// never reads one); each inputPaths entry falls back to the pre-Finding-
// 12 behavior of redacting only its VALUES (via collectLeafStrings), the
// same limitation this whole change exists to close, rather than risking
// a corrupt splice for an offset apply's fast path couldn't verify;
// see apply's own doc comment for why that path is expected to never
// actually fire against real Messages API bodies.
func applyPerPath(raw []byte, paths []string, inputPaths []string, tf func(string) (string, error)) ([]byte, error) {
	root := gjson.ParseBytes(raw)
	out := raw
	for _, p := range paths {
		orig := root.Get(p).String()
		newVal, err := tf(orig)
		if err != nil {
			return nil, fmt.Errorf("transform %s: %w", p, err)
		}
		if newVal == orig {
			continue // skip a no-op write so byte layout stays maximally stable
		}
		var err2 error
		if out, err2 = setChecked(out, p, newVal); err2 != nil {
			return nil, err2
		}
	}
	for _, ip := range inputPaths {
		var leafPaths []string
		collectLeafStrings(gjson.ParseBytes(out).Get(ip), ip, &leafPaths)
		for _, p := range leafPaths {
			root := gjson.ParseBytes(out)
			orig := root.Get(p).String()
			newVal, err := tf(orig)
			if err != nil {
				return nil, fmt.Errorf("transform %s: %w", p, err)
			}
			if newVal == orig {
				continue
			}
			var err2 error
			if out, err2 = setChecked(out, p, newVal); err2 != nil {
				return nil, err2
			}
		}
	}
	return out, nil
}

// setChecked writes newVal at p and reads it back. sjson and gjson read
// a few path characters differently (sjson takes a leading ":" as "the
// next part is a key", gjson does not), so for a key such as ":" sjson
// writes a new key beside the old one and leaves the original value in
// place. Reading back through gjson, which found the value, catches that
// and any other disagreement, and refuses the body instead of sending it.
func setChecked(out []byte, p, newVal string) ([]byte, error) {
	next, err := sjson.SetBytes(out, p, newVal)
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", p, err)
	}
	if got := gjson.GetBytes(next, p); got.Type != gjson.String || got.String() != newVal {
		return nil, shapeErrorf("request body has a key the proxy cannot rewrite safely; blocking rather than risking unredacted content")
	}
	return next, nil
}

// redactValue recursively redacts both object keys and string values
// within v via tf, returning v's own fully-redacted raw JSON text with
// every other byte (number/bool/null formatting, unchanged strings'
// exact original escaping, key order) reproduced from v.Raw verbatim.
// Used only for a tool_use/mcp_tool_use block's "input" object, whose
// schema is per-tool and unknown ahead of time: unlike the rest of the
// body (where object keys are ALWAYS protocol structure like role, type,
// and tool_use.id/name, which must never be tokenized), everything inside
// input is tool-parameter content, and that includes keys a tool
// legitimately uses to carry real data. A published nmap-scanning MCP
// server, for one real example, returns findings keyed by IP address
// ("per_host": {"10.1.2.3": {...}}) rather than as a value, a shape
// this package's own value-only walk had no way to protect.
//
// Processing is bottom-up by construction (a child's redacted text is
// computed, via recursion, before its parent assembles its own), so
// nothing here needs the byte-offset tricks apply's fast path relies on:
// each level builds a brand new string rather than patching the
// original, so there are no stale offsets to invalidate.
//
// Every replacement key or value is re-encoded via jsonEncodeString,
// matching sjson's own string-escaping behavior byte-for-byte -- while
// anything left unchanged is copied from its own v.Raw verbatim, so a
// redaction elsewhere in the same input never touches formatting or
// escaping the rest of it already had.
func redactValue(v gjson.Result, tf func(string) (string, error)) (string, error) {
	switch {
	case v.Type == gjson.String:
		orig := v.String()
		newVal, err := tf(orig)
		if err != nil {
			return "", err
		}
		if newVal == orig {
			return v.Raw, nil
		}
		encoded, err := jsonEncodeString(newVal)
		if err != nil {
			return "", err
		}
		return string(encoded), nil

	case v.IsObject():
		var b strings.Builder
		b.WriteByte('{')
		first := true
		var iterErr error
		v.ForEach(func(key, val gjson.Result) bool {
			childRaw, err := redactValue(val, tf)
			if err != nil {
				iterErr = err
				return false
			}
			newKey, err := tf(key.String())
			if err != nil {
				iterErr = err
				return false
			}
			keyEncoded, err := jsonEncodeString(newKey)
			if err != nil {
				iterErr = err
				return false
			}
			if !first {
				b.WriteByte(',')
			}
			first = false
			b.Write(keyEncoded)
			b.WriteByte(':')
			b.WriteString(childRaw)
			return true
		})
		if iterErr != nil {
			return "", iterErr
		}
		b.WriteByte('}')
		return b.String(), nil

	case v.IsArray():
		var b strings.Builder
		b.WriteByte('[')
		first := true
		var iterErr error
		v.ForEach(func(_, val gjson.Result) bool {
			childRaw, err := redactValue(val, tf)
			if err != nil {
				iterErr = err
				return false
			}
			if !first {
				b.WriteByte(',')
			}
			first = false
			b.WriteString(childRaw)
			return true
		})
		if iterErr != nil {
			return "", iterErr
		}
		b.WriteByte(']')
		return b.String(), nil

	default:
		// number, bool, null -- never content, always passed through
		// verbatim.
		return v.Raw, nil
	}
}

// collectPaths returns every content-carrying string leaf's gjson path,
// PLUS separately (inputPaths) the path of every tool_use/mcp_tool_use
// block's whole "input" object, which needs different handling from
// every other leaf (see redactValue's doc comment: its schema is
// per-tool and unknown ahead of time, so unlike the rest of the body its
// object KEYS can carry real content too, not just its values), plus
// the first unrecognized content block type encountered (empty string if
// none). See collectBlockArrayPaths and Tokenize/Detokenize's own doc
// comments for why an unrecognized type is reported rather than silently
// skipped, and why the two callers deliberately react to it differently.
//
// The top-level "system" field is deliberately NEVER walked: it's
// entirely the harness's own fixed instructions, skill/tool
// descriptions, and boilerplate (any domains appearing there, e.g.
// claude.ai, github.com in tool descriptions or the "/help" feedback
// link, are never client or user-typed content). End users and
// operators don't write into "system"; that's not how the Messages API
// or Claude Code work; real content always lives in "messages".
// Scanning it serves no PII-protection purpose, and doing so
// anyway has real downside: substituting a fake token in place of a
// domain the model's own tool descriptions reference by name degrades
// Claude's understanding of its own capabilities for no protective
// benefit, and rewriting Anthropic's own expected boilerplate risks
// looking like tampering to anything on their side that might validate
// its shape. This is unrelated to a "role":"system" MESSAGE inside the
// "messages" array below (a separate, documented mid-conversation role
// that legitimately can carry real operator-written content); only the
// top-level field is excluded.
func collectPaths(raw []byte) (paths []string, inputPaths []string, unknownType string) {
	root := gjson.ParseBytes(raw)
	note := func(t string) {
		if t != "" && unknownType == "" {
			unknownType = t
		}
	}

	note(collectMessagePaths(root, "", &paths, &inputPaths))

	// Message Batches. A create-batch body holds one ordinary Messages
	// request per entry under requests[].params, and each line of a
	// batch's results holds one ordinary response under result.message.
	// Neither was walked, so a batch client pointed at the proxy sent
	// every conversation unredacted and got placeholders back.
	if reqs := root.Get("requests"); reqs.IsArray() {
		reqs.ForEach(func(ri, req gjson.Result) bool {
			if params := req.Get("params"); params.IsObject() {
				note(collectMessagePaths(params, fmt.Sprintf("requests.%d.params.", ri.Int()), &paths, &inputPaths))
			}
			return true
		})
	}
	if msg := root.Get("result.message"); msg.IsObject() {
		note(collectMessagePaths(msg, "result.message.", &paths, &inputPaths))
	}

	return paths, inputPaths, unknownType
}

// collectMessagePaths collects the paths for one Messages API request or
// response object. prefix is that object's own gjson path with a
// trailing dot, or "" when it is the body's root.
func collectMessagePaths(obj gjson.Result, prefix string, paths *[]string, inputPaths *[]string) (unknownType string) {
	note := func(t string) {
		if t != "" && unknownType == "" {
			unknownType = t
		}
	}

	message := func(msg gjson.Result, base string) {
		if !msg.IsObject() {
			note(collectOddStrings(msg, base, paths))
			return
		}
		switch content := msg.Get("content"); {
		case content.Type == gjson.String:
			*paths = append(*paths, base+".content")
		case content.IsArray():
			note(collectBlockArrayPaths(content, base+".content", paths, inputPaths))
		case content.IsObject():
			note(collectBlockPaths(content, base+".content", paths, inputPaths))
		}
		note(collectOtherFields(msg, base, paths, "role", "content"))
	}
	if msgs := obj.Get("messages"); msgs.IsArray() {
		msgs.ForEach(func(mi, msg gjson.Result) bool {
			message(msg, fmt.Sprintf("%smessages.%d", prefix, mi.Int()))
			return true
		})
	} else {
		message(msgs, prefix+"messages")
	}

	if tools := obj.Get("tools"); tools.IsArray() {
		tools.ForEach(func(ti, tool gjson.Result) bool {
			base := fmt.Sprintf("%stools.%d", prefix, ti.Int())
			collectMCPToolPaths(tool, base, paths)
			// The API's own search and fetch tools can be limited to
			// domains, or kept from some, and the user writes those.
			if typ := tool.Get("type").String(); strings.HasPrefix(typ, "web_search_") || strings.HasPrefix(typ, "web_fetch_") {
				collectAllStrings(tool.Get("allowed_domains"), base+".allowed_domains", paths)
				collectAllStrings(tool.Get("blocked_domains"), base+".blocked_domains", paths)
			}
			return true
		})
	}

	if sg := obj.Get("safeguards"); sg.Exists() {
		collectSafeguardStrings(sg, prefix+"safeguards", paths)
	}

	// Non-streaming responses are a single Message object with a
	// top-level "content" array (no "messages" wrapper; the response
	// IS the content, unlike a request body).
	if content := obj.Get("content"); content.IsArray() {
		note(collectBlockArrayPaths(content, prefix+"content", paths, inputPaths))
	}

	// A field this walker does not know (a newer API feature, or one a
	// client adds) used to go upstream as sent. Refusing it, as the Chat
	// Completions walker does, would break Claude Code the day Anthropic
	// adds a field, so its text is scanned instead. The known fields keep
	// their own handling above, or are left alone on purpose.
	obj.ForEach(func(key, val gjson.Result) bool {
		if !knownMessagesFields[key.String()] {
			collectAllStrings(val, prefix+escapeGJSONKey(key.String()), paths)
		}
		return true
	})

	return unknownType
}

// knownMessagesFields are the top-level fields of a Messages request or
// response (and of a batch entry) that collectMessagePaths walks itself
// or leaves alone on purpose: protocol values, Claude Code's own prompt
// and settings (system, metadata, thinking, context_management,
// output_config), and the fields documented as not scanned
// (stop_sequences, mcp_servers).
var knownMessagesFields = map[string]bool{
	// request
	"model": true, "messages": true, "system": true, "tools": true, "tool_choice": true,
	"max_tokens": true, "temperature": true, "top_p": true, "top_k": true,
	"stop_sequences": true, "stream": true, "metadata": true, "thinking": true,
	"safeguards": true, "mcp_servers": true, "container": true,
	"context_management": true, "output_config": true, "service_tier": true,
	"anthropic_version": true, "anthropic_beta": true, "betas": true,
	// batches
	"requests": true, "custom_id": true, "params": true, "result": true,
	// response
	"id": true, "type": true, "role": true, "content": true, "stop_reason": true,
	"stop_sequence": true, "usage": true,
}

// SystemText returns the text of a Messages request's system prompt, or of
// each request's in a batch, one part per line. The walker leaves this
// field as it is; the proxy looks at it (see checkSystem there).
func SystemText(raw []byte) string {
	var b strings.Builder
	var add func(v gjson.Result)
	add = func(v gjson.Result) {
		switch {
		case v.Type == gjson.String:
			b.WriteString(v.String())
			b.WriteByte('\n')
		case v.IsObject() || v.IsArray():
			v.ForEach(func(_, child gjson.Result) bool {
				add(child)
				return true
			})
		}
	}
	root := gjson.ParseBytes(raw)
	add(root.Get("system"))
	root.Get("requests").ForEach(func(_, req gjson.Result) bool {
		add(req.Get("params.system"))
		return true
	})
	return b.String()
}

// collectAllStrings appends the path of every string leaf under v.
// Object keys are left as they are.
func collectAllStrings(v gjson.Result, path string, out *[]string) {
	switch {
	case v.Type == gjson.String:
		*out = append(*out, path)
	case v.IsObject():
		v.ForEach(func(key, val gjson.Result) bool {
			collectAllStrings(val, path+"."+escapeGJSONKey(key.String()), out)
			return true
		})
	case v.IsArray():
		i := 0
		v.ForEach(func(_, val gjson.Result) bool {
			collectAllStrings(val, fmt.Sprintf("%s.%d", path, i), out)
			i++
			return true
		})
	}
}

// collectBlockArrayPaths applies the per-block-type routing rules (text,
// tool_result/mcp_tool_result, tool_use/mcp_tool_use, and the skipped
// types) to a content-block array at basePath, appending every
// content-carrying leaf path it finds (or, for tool_use/mcp_tool_use,
// its whole "input" object's path to inputPaths instead; see
// collectPaths' doc comment). Shared between messages[].content (request
// bodies) and the top-level content array (non-streaming response
// bodies); both are the same content-block-array shape.
//
// Returns the first block (or, for tool_result/mcp_tool_result, nested
// content sub-block) type it doesn't recognize as either routable or
// deliberately skipped. A bare blocklist-plus-fixed-switch with no
// default case would mean any block type this list doesn't yet know
// about (a new Anthropic feature, a provider-specific block, a nested
// tool_result content type other than text/image) silently contributes
// zero paths, so its real content passes through completely unredacted
// with no error and no log line: a block of an unrecognized type
// carrying real text would tokenize zero times and reach the outbound
// request body unchanged.
func collectBlockArrayPaths(blocks gjson.Result, basePath string, paths *[]string, inputPaths *[]string) (unknownType string) {
	blocks.ForEach(func(bi, block gjson.Result) bool {
		if p := collectBlockPaths(block, fmt.Sprintf("%s.%d", basePath, bi.Int()), paths, inputPaths); p != "" && unknownType == "" {
			unknownType = p
		}
		return true
	})
	return unknownType
}

// collectBlockPaths is collectBlockArrayPaths for one block.
func collectBlockPaths(block gjson.Result, blockBase string, paths *[]string, inputPaths *[]string) (unknownType string) {
	note := func(p string) {
		if p != "" && unknownType == "" {
			unknownType = p
		}
	}
	if !block.IsObject() || block.Get("type").Type != gjson.String {
		return collectOddStrings(block, blockBase, paths)
	}
	typ := block.Get("type").String()
	if skipBlockTypes[typ] {
		return ""
	}

	switch typ {
	case "thinking", "connector_text":
		if _, _, _, signed := SignedText(block); signed {
			note(collectOtherFields(block, blockBase, paths, thinkingFields[typ])) // for its text see originals
			break
		}
		note(collectOtherFields(block, blockBase, paths))
	case "text":
		note(collectOddStrings(block.Get("text"), blockBase+".text", paths))
		note(collectCitations(block.Get("citations"), blockBase+".citations", paths))
		note(collectOtherFields(block, blockBase, paths, "text", "citations"))
	case "document":
		docPaths, p := documentPaths(block, blockBase)
		if p != "" {
			if unknownType == "" {
				unknownType = fmt.Sprintf("document (%s)", p)
			}
		} else {
			*paths = append(*paths, docPaths...)
		}
	case "advisor_tool_result":
		// Another model's advice: its text, or sealed. The API wants it
		// back as it was; text it wrote has placeholders in it, no values.
		note(collectOtherFields(block, blockBase, paths))
	case "search_result":
		srPaths, p := searchResultPaths(block, blockBase)
		if p != "" {
			note(fmt.Sprintf("search_result (%s)", p))
		} else {
			*paths = append(*paths, srPaths...)
		}
	case "tool_result", "mcp_tool_result":
		tc := block.Get("content")
		if tc.Type == gjson.String {
			*paths = append(*paths, blockBase+".content")
		} else if tc.IsArray() {
			tc.ForEach(func(ti, sub gjson.Result) bool {
				subType := sub.Get("type").String()
				switch subBase := fmt.Sprintf("%s.content.%d", blockBase, ti.Int()); {
				case !sub.IsObject() || sub.Get("type").Type != gjson.String:
					note(collectOddStrings(sub, subBase, paths))
				case subType == "text":
					note(collectOddStrings(sub.Get("text"), subBase+".text", paths))
					note(collectCitations(sub.Get("citations"), subBase+".citations", paths))
					note(collectOtherFields(sub, subBase, paths, "text", "citations"))
				case skipBlockTypes[subType]:
					// intentionally skipped, e.g. an image sub-block
				case subType == "document":
					docPaths, p := documentPaths(sub, fmt.Sprintf("%s.content.%d", blockBase, ti.Int()))
					if p != "" {
						if unknownType == "" {
							unknownType = fmt.Sprintf("document (%s)", p)
						}
					} else {
						*paths = append(*paths, docPaths...)
					}
				case subType == "tool_reference":
					// Client-side tool search (Claude Code's
					// ToolSearch) returns these to load a deferred
					// tool. tool_name must match a tools[] entry
					// byte-for-byte, so tokenizing it would break
					// the reference, and the same name already goes
					// upstream unredacted in tools[] and in
					// tool_use's "name". Nothing to redact.
					if p := shapeProblem(sub, "type", "tool_name", "cache_control"); p != "" && unknownType == "" {
						unknownType = fmt.Sprintf("tool_reference (%s)", p)
					}
				case subType == "search_result":
					srPaths, p := searchResultPaths(sub, fmt.Sprintf("%s.content.%d", blockBase, ti.Int()))
					if p != "" {
						if unknownType == "" {
							unknownType = fmt.Sprintf("search_result (%s)", p)
						}
					} else {
						*paths = append(*paths, srPaths...)
					}
				default:
					if unknownType == "" {
						unknownType = subType
					}
				}
				return true
			})
		} else {
			note(collectOddStrings(tc, blockBase+".content", paths))
		}
		note(collectOtherFields(block, blockBase, paths, "content", "is_error"))
	case "tool_use", "mcp_tool_use":
		*inputPaths = append(*inputPaths, blockBase+".input")
		note(collectOtherFields(block, blockBase, paths, "name", "server_name", "input", "caller"))
	case "tool_addition", "tool_removal":
		// Only an MCP tool's inline definition has anything to
		// redact; see toolChangeProblem and collectMCPToolPaths.
		if p := toolChangeProblem(block); p != "" {
			if unknownType == "" {
				unknownType = fmt.Sprintf("%s (%s)", typ, p)
			}
		} else if def := block.Get("tool.definition"); def.IsObject() {
			collectMCPToolPaths(def, blockBase+".tool.definition", paths)
		}
	case "fallback":
		// Nothing to redact; see fallbackProblem.
		if p := fallbackProblem(block); p != "" && unknownType == "" {
			unknownType = fmt.Sprintf("fallback (%s)", p)
		}
	case "compaction":
		// Never touched, like thinking; see compactionProblem.
		if p := compactionProblem(block); p != "" && unknownType == "" {
			unknownType = fmt.Sprintf("compaction (%s)", p)
		}
	default:
		if unknownType == "" {
			unknownType = typ
		}
	}
	return unknownType
}

// opaqueKeys are the fields that must reach the API as they were sent,
// wherever they stand: identifiers other parts refer to, signatures,
// encrypted content, and the API's own words.
var opaqueKeys = map[string]bool{
	"id": true, "tool_use_id": true, "type": true, "role": true, "signature": true,
	"cache_control": true, "encrypted_content": true, "encrypted_index": true, "encrypted_stdout": true,
}

// collectOddStrings appends the path of every string in v, a value in a
// place or a form the API does not document, except in opaqueKeys. It
// returns a problem if v holds file data, which cannot be scanned.
func collectOddStrings(v gjson.Result, path string, out *[]string) (problem string) {
	switch {
	case v.Type == gjson.String:
		*out = append(*out, path)
	case v.IsObject():
		if v.Get("data").Type == gjson.String && (v.Get("media_type").Exists() || v.Get("type").String() == "base64") {
			return "file data in an unexpected place"
		}
		return collectOtherFields(v, path, out)
	case v.IsArray():
		v.ForEach(func(i, val gjson.Result) bool {
			problem = collectOddStrings(val, fmt.Sprintf("%s.%d", path, i.Int()), out)
			return problem == ""
		})
	}
	return problem
}

// collectCitations collects the text of citations: quotes from documents
// the request carried, which have placeholders in them. One of a web search
// is left alone. The provider made it of public pages, and seals it.
func collectCitations(citations gjson.Result, path string, out *[]string) (problem string) {
	if !citations.IsArray() {
		return collectOddStrings(citations, path, out)
	}
	citations.ForEach(func(i, c gjson.Result) bool {
		problem = collectCitation(c, fmt.Sprintf("%s.%d", path, i.Int()), out)
		return problem == ""
	})
	return problem
}

func collectCitation(c gjson.Result, path string, out *[]string) string {
	if !c.IsObject() {
		return collectOddStrings(c, path, out)
	}
	if t := c.Get("type"); t.Type == gjson.String && strings.HasPrefix(t.String(), "web_") {
		return ""
	}
	return collectOtherFields(c, path, out, "file_id")
}

// DetokenizeAdvice restores the text of an advisor_tool_result, which comes
// whole in its content_block_start event. Each original is saved first; if
// that fails, the event stays as it came.
func DetokenizeAdvice(event []byte, tf func(string) string, save func(restored, original string) error) []byte {
	const path = "content_block.content"
	if !gjson.ValidBytes(event) {
		return event
	}
	var paths []string
	collectOddStrings(gjson.GetBytes(event, path), path, &paths)
	out, err := apply(event, paths, nil, func(s string) (string, error) { return tf(s), nil })
	if err != nil {
		return event
	}
	EachChange(gjson.GetBytes(out, path), gjson.GetBytes(event, path), func(restored, original string) {
		if err == nil {
			err = save(restored, original)
		}
	})
	if err != nil {
		return event
	}
	return out
}

// DetokenizeCitation restores the citation of a citations_delta event.
func DetokenizeCitation(event []byte, tf func(string) string, save func(restored, original string)) []byte {
	const path = "delta.citation"
	if !gjson.ValidBytes(event) {
		return event
	}
	var paths []string
	collectCitation(gjson.GetBytes(event, path), path, &paths)
	out, err := apply(event, paths, nil, func(s string) (string, error) { return tf(s), nil })
	if err != nil {
		return event
	}
	EachChange(gjson.GetBytes(out, path), gjson.GetBytes(event, path), save)
	return out
}

// collectOtherFields is collectOddStrings for the fields of obj other than
// known, which the caller has seen to.
func collectOtherFields(obj gjson.Result, path string, out *[]string, known ...string) (problem string) {
	obj.ForEach(func(key, val gjson.Result) bool {
		k := key.String()
		opaque := opaqueKeys[k] && (k != "type" || val.Type == gjson.String)
		if !opaque && !slices.Contains(known, k) {
			problem = collectOddStrings(val, path+"."+escapeGJSONKey(k), out)
		}
		return problem == ""
	})
	return problem
}

// shapeProblem reports why v isn't a JSON object whose keys all come
// from allowed (empty string if it is).
//
// Used for the block types collectBlockArrayPaths passes through
// without scanning. Skipping each of them is justified only by what its
// known fields hold (tool names, model names, tool definitions -- none
// of it client content), and that reasoning says nothing about a field
// added later, which could hold anything. So a pass-through block with
// any other key is reported as unrecognized instead, rather than riding
// through unredacted just because its type is known.
func shapeProblem(v gjson.Result, allowed ...string) string {
	if !v.IsObject() {
		return "not an object"
	}
	var problem string
	v.ForEach(func(key, _ gjson.Result) bool {
		if !slices.Contains(allowed, key.String()) {
			problem = fmt.Sprintf("unexpected field %q", key.String())
			return false
		}
		return true
	})
	return problem
}

// toolChangeProblem checks a tool_addition / tool_removal block
// (mid-conversation tool changes) against its exact known shape, the
// same way shapeProblem does for a single object. Claude Code sends
// these in a role "system" message when an MCP server connects or
// disconnects mid-session, naming the tool either by reference (a
// tool_reference whose "name" must match a tools[] entry byte-for-byte)
// or, for an addition only, by value (a tool_definition wrapping a whole
// tools[] entry). Neither carries client content: the definition is the
// same harness-authored data the top-level "tools" array holds, which
// is never walked (see collectPaths), so passing it through unscanned
// here is consistent with that rather than a new exposure.
func toolChangeProblem(block gjson.Result) string {
	if p := shapeProblem(block, "type", "tool", "cache_control"); p != "" {
		return p
	}
	tool := block.Get("tool")
	switch toolType := tool.Get("type").String(); toolType {
	case "tool_reference":
		if p := shapeProblem(tool, "type", "name"); p != "" {
			return "tool reference " + p
		}
	case "tool_definition":
		if block.Get("type").String() != "tool_addition" {
			return "tool_definition outside a tool_addition"
		}
		if p := shapeProblem(tool, "type", "definition"); p != "" {
			return "tool definition " + p
		}
		if !tool.Get("definition").IsObject() {
			return "tool definition not an object"
		}
	default:
		return fmt.Sprintf("unexpected tool type %q", toolType)
	}
	return ""
}

// fallbackProblem checks a fallback block against its exact known shape,
// {"type":"fallback","from":{"model":...},"to":{"model":...}}. The API
// puts one in an assistant turn wherever a server-side refusal fallback
// switched models mid-response, and Claude Code may echo it back on the
// next request. It's an audit marker naming two models: protocol data,
// like the top-level "model" field, never client content.
func fallbackProblem(block gjson.Result) string {
	if p := shapeProblem(block, "type", "from", "to"); p != "" {
		return p
	}
	for _, side := range []string{"from", "to"} {
		v := block.Get(side)
		if p := shapeProblem(v, "model"); p != "" {
			return fmt.Sprintf("%q %s", side, p)
		}
		if v.Get("model").Type != gjson.String {
			return fmt.Sprintf("%q model not a string", side)
		}
	}
	return ""
}

// compactionProblem checks a compaction block (server-side compaction's
// summary of the turns it replaces) against its exact known shape.
//
// It's never touched in either direction, for the same two reasons as
// thinking blocks (see skipBlockTypes). The block is signed: the API
// rejects it on replay if a single byte of its summary changed. And the
// summary was written by the model from the conversation as the model
// received it -- already tokenized -- so it holds nothing from the
// local side that hasn't already gone upstream; leaving the response
// copy untouched means the client echoes back exactly those bytes. Its
// tool_changes (tool changes the summarized turns made, carried past
// the summary) get the same shape check as standalone ones.
func compactionProblem(block gjson.Result) string {
	if p := shapeProblem(block, "type", "content", "encrypted_content", "tool_changes", "cache_control"); p != "" {
		return p
	}
	if c := block.Get("content"); c.Exists() && c.Type != gjson.String && c.Type != gjson.Null {
		return "content not a string"
	}
	if e := block.Get("encrypted_content"); e.Exists() && e.Type != gjson.String {
		return "encrypted_content not a string"
	}
	tc := block.Get("tool_changes")
	if !tc.Exists() {
		return ""
	}
	if !tc.IsArray() {
		return "tool_changes not an array"
	}
	var problem string
	tc.ForEach(func(_, change gjson.Result) bool {
		typ := change.Get("type").String()
		if typ != "tool_addition" && typ != "tool_removal" {
			problem = fmt.Sprintf("tool_changes entry of type %q", typ)
			return false
		}
		if p := toolChangeProblem(change); p != "" {
			problem = fmt.Sprintf("tool_changes %s %s", typ, p)
			return false
		}
		return true
	})
	return problem
}

// searchResultPaths returns the content-carrying string paths of a
// search_result sub-block at base (its source, title, and each text
// block in its content), or a description of why it doesn't have the
// exact known shape (empty string if it does).
//
// Unlike the pass-through types above, a search_result carries real
// content and is always scanned. Claude Code produces one inside a
// tool_result both for its own web search (public results, already
// fetched on Anthropic's side) and for a local MCP tool that returns
// search results -- an internal wiki or ticket search, say, whose
// source URLs, titles and snippets are exactly the client data this
// proxy exists to keep off the wire. Nothing in the block tells the two
// apart, so both are treated as the MCP case. The strict shape check is
// what makes that complete: a field this function doesn't know to scan
// fails closed instead of going out unscanned.
func searchResultPaths(sr gjson.Result, base string) (paths []string, problem string) {
	if p := shapeProblem(sr, "type", "source", "title", "content", "citations", "cache_control"); p != "" {
		return nil, p
	}
	for _, field := range []string{"source", "title"} {
		if sr.Get(field).Type != gjson.String {
			return nil, fmt.Sprintf("%s not a string", field)
		}
		paths = append(paths, base+"."+field)
	}
	content := sr.Get("content")
	if !content.IsArray() {
		return nil, "content not an array"
	}
	content.ForEach(func(ci, block gjson.Result) bool {
		if p := shapeProblem(block, "type", "text"); p != "" {
			problem = "content block " + p
			return false
		}
		if block.Get("type").String() != "text" || block.Get("text").Type != gjson.String {
			problem = "content block not a text block"
			return false
		}
		paths = append(paths, fmt.Sprintf("%s.content.%d.text", base, ci.Int()))
		return true
	})
	if problem != "" {
		return nil, problem
	}
	if c := sr.Get("citations"); c.Exists() {
		if p := shapeProblem(c, "enabled"); p != "" {
			return nil, "citations " + p
		}
		if e := c.Get("enabled"); e.Exists() && e.Type != gjson.True && e.Type != gjson.False {
			return nil, "citations.enabled not a boolean"
		}
	}
	return paths, ""
}

// collectLeafStrings recursively finds every string leaf inside an
// arbitrary JSON value. Used only for tool_use.input, whose schema is
// per-tool and unknown ahead of time. Unlike the rest of the body,
// everything inside input is tool-parameter content with no
// protocol/structural fields mixed in, so a fully generic walk is safe
// specifically there (it would NOT be safe at the top level: model,
// role, type, tool_use.id/name, etc. must never be tokenized).
func collectLeafStrings(v gjson.Result, path string, out *[]string) {
	join := func(child string) string {
		if path == "" {
			return child
		}
		return path + "." + child
	}
	switch {
	case v.Type == gjson.String:
		*out = append(*out, path)
	case v.IsObject():
		v.ForEach(func(key, val gjson.Result) bool {
			collectLeafStrings(val, join(escapeGJSONKey(key.String())), out)
			return true
		})
	case v.IsArray():
		i := 0
		v.ForEach(func(_, val gjson.Result) bool {
			collectLeafStrings(val, join(fmt.Sprintf("%d", i)), out)
			i++
			return true
		})
	}
}

// mcpToolNamePrefix is how Claude Code names every tool that comes from
// an MCP server: "mcp__<server>__<tool>".
const mcpToolNamePrefix = "mcp__"

// collectMCPToolPaths finds the operator-authored text in one tool
// definition, if it belongs to an MCP server: its description, and the
// descriptive strings in its input schema (see collectSchemaPaths).
//
// Only MCP tools, on purpose. The built-in tools' definitions are the
// harness's own fixed text, the same kind of content as the top-level
// "system" field and left alone for the same reason: they name CDNs and
// claude.ai URLs the model has to read as written. An MCP server is
// local infrastructure the operator runs, and a description such as
// "Query the billing DB at db01.client.example" is client data that used
// to go out with every request. Tokenizing it is stable from request to
// request, like everything else here, so it does not disturb the prompt
// cache the tool list sits at the front of.
//
// The tool's name is never touched: it is the identifier tool_use blocks
// refer back to, and the API restricts its characters.
func collectMCPToolPaths(tool gjson.Result, base string, paths *[]string) {
	if !strings.HasPrefix(tool.Get("name").String(), mcpToolNamePrefix) {
		return
	}
	if tool.Get("description").Type == gjson.String {
		*paths = append(*paths, base+".description")
	}
	collectSchemaPaths(tool.Get("input_schema"), base+".input_schema", paths)
}

// collectSchemaPaths walks a JSON Schema and collects the strings that
// are free text or sample data: description and title, and every string
// under default, const, enum and examples. Everything structural is left
// alone -- property names, required, type, format, pattern, $ref -- so
// the schema still validates the same inputs. A tokenized enum or
// default stays consistent end to end: the model answers with the token,
// and the response path restores the real value before the tool runs.
//
// It has to follow the schema's own structure instead of matching key
// names anywhere, because a property can itself be called "description"
// or "default".
func collectSchemaPaths(schema gjson.Result, path string, paths *[]string) {
	if !schema.IsObject() {
		return
	}
	each := func(v gjson.Result, base string) {
		i := 0
		v.ForEach(func(key, child gjson.Result) bool {
			if v.IsArray() {
				collectSchemaPaths(child, fmt.Sprintf("%s.%d", base, i), paths)
				i++
			} else {
				collectSchemaPaths(child, base+"."+escapeGJSONKey(key.String()), paths)
			}
			return true
		})
	}
	schema.ForEach(func(key, val gjson.Result) bool {
		k := key.String()
		sub := path + "." + escapeGJSONKey(k)
		switch k {
		case "description", "title":
			if val.Type == gjson.String {
				*paths = append(*paths, sub)
			}
		case "default", "const", "enum", "examples":
			collectLeafStrings(val, sub, paths)
		case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas",
			"anyOf", "oneOf", "allOf", "prefixItems":
			// A map of name -> schema, or a list of schemas.
			if val.IsObject() || val.IsArray() {
				each(val, sub)
			}
		case "items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames":
			// One schema ("items" may also be a list in older drafts).
			if val.IsArray() {
				each(val, sub)
			} else {
				collectSchemaPaths(val, sub, paths)
			}
		default:
			// "$comment", and what editors and generators add
			// ("markdownDescription", "x-...").
			if !schemaProtocolKeys[k] {
				collectLeafStrings(val, sub, paths)
			}
		}
		return true
	})
}

// schemaProtocolKeys are the JSON Schema keywords whose strings decide
// what validates or how the schema is put together.
var schemaProtocolKeys = map[string]bool{
	"type": true, "format": true, "pattern": true, "required": true, "nullable": true,
	"dependentRequired": true, "dependencies": true, "discriminator": true,
	"contentEncoding": true, "contentMediaType": true, "contentSchema": true,
	"unevaluatedItems": true, "unevaluatedProperties": true, "additionalItems": true,
	"id": true, "$id": true, "$ref": true, "$schema": true, "$anchor": true, "$vocabulary": true,
	"$dynamicRef": true, "$dynamicAnchor": true, "$recursiveRef": true, "$recursiveAnchor": true,
}

// safeguardProtocolKeys are the keys under "safeguards" whose values
// are protocol, not local context: the check's own type tags, and the
// tool_use IDs a prior turn's context is attached to, which must keep
// matching the IDs in "messages" byte for byte.
var safeguardProtocolKeys = map[string]bool{
	"type":         true,
	"tool_use_ids": true,
}

// collectSafeguardStrings finds every string value under the top-level
// "safeguards" request field, except those under safeguardProtocolKeys.
//
// In auto mode Claude Code sends this field so the server can review
// tool calls itself, and its classifier_context carries a copy of local
// state the conversation also describes: the working directory, the git
// remote, the operator's permission allow/deny rules and auto-mode
// environment notes. Those are exactly where an engagement's hostnames,
// IPs and repository names turn up, and the copies in "messages" are
// already tokenized, so leaving this field alone sent the real values
// next to their tokens. Its shape is versioned by Claude Code ("v") and
// grows over time, so it is walked generically rather than against a
// field allowlist: an unknown field gets scanned instead of either
// slipping through or blocking every auto-mode request. Object keys are
// left alone; here they are the schema's own field names.
func collectSafeguardStrings(v gjson.Result, path string, out *[]string) {
	switch {
	case v.Type == gjson.String:
		*out = append(*out, path)
	case v.IsObject():
		v.ForEach(func(key, val gjson.Result) bool {
			if !safeguardProtocolKeys[key.String()] {
				collectSafeguardStrings(val, path+"."+escapeGJSONKey(key.String()), out)
			}
			return true
		})
	case v.IsArray():
		i := 0
		v.ForEach(func(_, val gjson.Result) bool {
			collectSafeguardStrings(val, fmt.Sprintf("%s.%d", path, i), out)
			i++
			return true
		})
	}
}

// DetokenizeValue walks an arbitrary standalone JSON value (not
// necessarily wrapped in a Messages API envelope) and replaces every
// string leaf AND object key with tf(original) via redactValue,
// preserving all other structure and byte layout. Used for a
// tool_use.input object reconstructed on its own from buffered SSE
// deltas during streaming, where there is no surrounding
// "messages"/"content" wrapper to route through; the same shape
// apply's inputPaths handling covers for the non-streaming case, via
// the same redactValue.
func DetokenizeValue(raw []byte, tf func(string) string) []byte {
	if !gjson.ValidBytes(raw) {
		return raw
	}
	out, err := redactValue(gjson.ParseBytes(raw), func(s string) (string, error) { return tf(s), nil })
	if err != nil {
		return raw
	}
	return []byte(out)
}

// escapeGJSONKey escapes characters that are syntactically significant in
// gjson/sjson dot-paths (., *, ?) so an object key containing one of them
// is treated as a literal path segment rather than a wildcard or a
// spurious path separator.
func escapeGJSONKey(key string) string {
	// gjson.Escape (not a hand-maintained subset) is authoritative here:
	// it escapes every character gjson's path parser treats as special
	// (previously this only covered ".", "*", "?" -- missing "|" and
	// "\", which let an object key containing either silently fail the
	// path lookup below, so the string never reached a detector and went
	// out unredacted). Using the library's own function also stays in
	// sync if a future gjson version reserves another character.
	return gjson.Escape(key)
}
