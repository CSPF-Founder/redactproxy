package redact

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Tool output is full of text inside other text: JSON in a JSON string,
// a log line with "\n" written out, a URL query, a page's HTML. There an
// escape sits right against a value or its label, and the patterns miss
// both: the "n" of "\n10.1.2.3" is a word character, "https:\/\/host" is
// no URL, and \"password\":\"x\" has a backslash where the closing quote
// should be. So text holding such escapes is scanned a second time with
// them decoded, and each match is mapped back to where it stands in the
// text. The text as written is scanned as always, so the second scan only
// adds; text without escapes, most of it, does not pay for it.

// viewEscapeRe matches what an encoder writes in place of one ASCII
// character, or a whole terminal color code. A backslash may be doubled
// once per level of quoting.
var viewEscapeRe = regexp.MustCompile(viewEntity + `|(?:\x1b|\\{1,4}(?:u001[bB]|x1[bB]|033|e))\[[0-9;]*m` +
	`|\\{1,4}(?:u00[0-7][0-9a-fA-F]|x[0-7][0-9a-fA-F]|["'/nrt])` +
	`|%(?:25)?(?:0[9aAdD]|[2-7][0-9a-fA-F])`)

// viewEntity is an HTML entity. The & of an HTML entity may itself be
// escaped, in a page's script: \x26#39;.
const viewEntity = `(?:\\{0,4}&|\\{1,4}(?:x26|u0026))(?:quot|apos|lt|gt|amp|nbsp|#0*(?:34|39|47|60|62)|#[xX]0*(?:22|27|2[fF]|3[cCeE]));`

var viewEntities = map[string]byte{
	"quot": '"', "34": '"', "22": '"', "apos": '\'', "39": '\'', "27": '\'',
	"lt": '<', "60": '<', "3c": '<', "gt": '>', "62": '>', "3e": '>',
	"47": '/', "2f": '/', "amp": '&',
}

func decodeViewEscape(m string) byte {
	var c byte
	last := m[len(m)-1]
	switch {
	case last == ';':
		m = strings.TrimLeft(m, `\`) // \&quot; is an escaped quote, then encoded
		for _, amp := range []string{"&", "x26", "u0026"} {
			m = strings.TrimPrefix(m, amp)
		}
		c = viewEntities[strings.TrimLeft(strings.ToLower(m[:len(m)-1]), "#x0")]
	case m[0] == '\x1b' || last == 'm':
		return ' '
	case strings.IndexByte(`"'/`, last) >= 0:
		return last
	case m[0] == '\\' && (last == 'n' || last == 'r'):
		return '\n'
	case m[0] == '\\' && last == 't':
		return '\t'
	default: // two hex digits
		c = unhexDigit(m[len(m)-2])<<4 | unhexDigit(last)
	}
	switch {
	case c == '\r':
		return '\n'
	case c == '\n' || c == '\t' || ' ' <= c && c <= '~':
		return c
	}
	return ' '
}

func unhexDigit(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// unescapedView returns text with its escapes decoded, and for each byte
// of the view, plus its end, the offset in text. ok is false when there
// is nothing to decode.
func unescapedView(text string) (view string, at []int, ok bool) {
	if !strings.ContainsAny(text, "\\%&\x1b") {
		return "", nil, false
	}
	locs := viewEscapeRe.FindAllStringIndex(text, -1)
	if locs == nil {
		return "", nil, false
	}
	var b strings.Builder
	b.Grow(len(text))
	at = make([]int, 0, len(text)+1)
	last := 0
	copyTo := func(end int) {
		b.WriteString(text[last:end])
		for ; last < end; last++ {
			at = append(at, last)
		}
	}
	for _, l := range locs {
		if l[0] < last {
			continue
		}
		copyTo(l[0])
		c := decodeViewEscape(text[l[0]:l[1]])
		b.WriteByte(c)
		at = append(at, l[0])
		last = l[1]
		if text[l[0]] != '%' || c != '+' && c != '(' && c != ')' {
			continue
		}
		// Encoded as a form: a "+" in the number that follows is a space.
		for ; last < len(text) && (isDigitByte(text[last]) || strings.IndexByte("+-.", text[last]) >= 0); last++ {
			if c := text[last]; c == '+' {
				b.WriteByte(' ')
			} else {
				b.WriteByte(c)
			}
			at = append(at, last)
		}
	}
	copyTo(len(text))
	return b.String(), append(at, len(text)), true
}

// scanned is what the detectors find in a text and in its unescaped view.
// It depends on nothing but the text, unlike the known values.
type scanned struct {
	dets     []Detection
	view     string
	at       []int // see unescapedView
	hasView  bool
	viewDets []Detection
}

func (e *Engine) scan(text string) (s scanned, err error) {
	// Side by side: in a large text each takes a while.
	var viewErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicAsError(&viewErr)
		if s.view, s.at, s.hasView = unescapedView(text); s.hasView {
			s.viewDets, viewErr = e.collectDetections(s.view)
		}
	}()
	dets, err := e.collectDetections(text)
	<-done
	s.dets = dets
	return s, errors.Join(err, viewErr)
}

// viewDetections returns the matches in text's unescaped view in text's own
// offsets.
func (e *Engine) viewDetections(text string, found scanned) []Detection {
	if !found.hasView {
		return nil
	}
	view, at := found.view, found.at
	dets := slices.Clone(found.viewDets)
	dets = append(dets, e.outsideAllowed(outsideDomains(e.knownValueDetections(view), view), dets, view)...)
	out := dets[:0]
	for _, d := range dets {
		start, end := at[d.Start], at[d.End]
		if written := text[start:end]; written != view[d.Start:d.End] {
			// An escape inside the match. A value replaced whole is keyed
			// as it is written, so it restores exactly. One that keeps part
			// of its text (a host, an address), or is stored in another
			// form, would not come back the same; it is left to the scan
			// of the text as written.
			if format, plus := d.Format, strings.TrimSuffix(written, view[d.Start+1:d.End]); format != nil &&
				view[d.Start] == '+' && len(plus) < len(written) {
				// A number whose "+" alone is escaped ("%2B14155550100").
				d.Format = func(tokens []string) string { return plus + strings.TrimPrefix(format(tokens), "+") }
				d.Start, d.End = start, end
				out = append(out, d)
				continue
			}
			if d.Format != nil || len(d.Lookups) != 1 || d.Lookups[0].Real != view[d.Start:d.End] {
				continue
			}
			d.Lookups = []lookup{{Real: written, Type: d.Lookups[0].Type}}
		}
		d.Start, d.End = start, end
		out = append(out, d)
	}
	return out
}

// allDetections is what the main pass works on: every match in text and
// in its unescaped view, with the allow list applied. Where both find the
// same span, the one that is replaced for certain comes first and wins
// (see resolveOverlaps): the view knows that "https:\/\/host" is a URL,
// the text as written may take the host for a path segment.
func (e *Engine) allDetections(text string) ([]Detection, error) {
	found, err := e.scan(text)
	if err != nil {
		return nil, err
	}
	return e.withKnown(text, found), nil
}

// withKnown is allDetections for a text that was scanned already.
func (e *Engine) withKnown(text string, found scanned) []Detection {
	dets := slices.Clone(found.dets)
	dets = append(dets, e.outsideAllowed(outsideDomains(e.knownValueDetections(text), text), dets, text)...)
	viewDets := e.viewDetections(text, found)
	if len(viewDets) == 0 {
		return e.filterAllowed(dets, text)
	}
	dets = dropHidingAddress(dets, viewDets)
	kept := e.filterAllowed(slices.Clone(dets), text)
	viewDets = dropInsideAllowed(viewDets, dets, kept)
	viewDets = e.filterAllowed(viewDets, text)

	out := make([]Detection, 0, len(viewDets)+len(kept))
	for _, d := range viewDets {
		if !d.PreserveIfUnknown {
			out = append(out, d)
		}
	}
	out = append(out, kept...)
	for _, d := range viewDets {
		if d.PreserveIfUnknown {
			out = append(out, d)
		}
	}
	return out
}

// dropHidingAddress drops a host match that took the last letter of an
// escape for the start of the host, where that hides an address: in
// "\n10-20-30-40.acme.com" the text as written has the label
// "n10-20-30-40", which is kept, and the view has the address.
func dropHidingAddress(dets, viewDets []Detection) []Detection {
	starts := map[int]int{} // by end
	for _, v := range viewDets {
		if v.hostIP != nil {
			starts[v.End] = v.Start
		}
	}
	if len(starts) == 0 {
		return dets
	}
	out := dets[:0]
	for _, d := range dets {
		if s, ok := starts[d.End]; ok && d.hostIP == nil && d.Start == s-1 {
			continue
		}
		out = append(out, d)
	}
	return out
}

// outsideDomains drops the known names of a client that are in a domain
// written another way: "acmebank" in "DC=acmebank,DC=local" and in
// "acmebank[.]local". The passes for those forms come later, and give the
// whole domain the placeholder it has everywhere.
func outsideDomains(known []Detection, text string) []Detection {
	isName := func(d Detection) bool {
		return d.Lookups[0].Type == tokenstore.EntityTenant || d.Lookups[0].Type == tokenstore.EntityWinDomain
	}
	if !slices.ContainsFunc(known, isName) {
		return known
	}
	var domains []tokenstore.Span
	if hasDotForm(text) {
		for _, m := range escapedDotsRe.FindAllStringIndex(text, -1) {
			if hasDotForm(text[m[0]:m[1]]) {
				domains = append(domains, tokenstore.Span{Start: m[0], End: m[1]})
			}
		}
	}
	if hasLDAPName(text) {
		for _, m := range ldapDomainRe.FindAllStringIndex(text, -1) {
			if startsWord(text, m[0]) {
				domains = append(domains, tokenstore.Span{Start: m[0], End: m[1]})
			}
		}
	}
	if len(domains) == 0 {
		return known
	}
	slices.SortFunc(domains, func(a, b tokenstore.Span) int { return a.Start - b.Start })
	return slices.DeleteFunc(known, func(d Detection) bool {
		// Of either kind, one can hold it: the last or the one before.
		i, _ := slices.BinarySearchFunc(domains, d.Start+1, func(s tokenstore.Span, start int) int { return s.Start - start })
		return isName(d) && withinAny(d, domains[max(0, i-2):i])
	})
}

// outsideAllowed drops the known names that are in a host or an address of
// dets which the allow list has: "acmebank" in the allowed
// "vpn.acmebank.com". A known password there is still one.
func (e *Engine) outsideAllowed(known, dets []Detection, text string) []Detection {
	isName := func(d Detection) bool {
		return d.Lookups[0].Type == tokenstore.EntityTenant || d.need != nil
	}
	if len(e.allowPatterns.Load().patterns) == 0 || !slices.ContainsFunc(known, isName) {
		return known
	}
	kept := map[[2]int]bool{}
	for _, d := range e.filterAllowed(slices.Clone(dets), text) {
		kept[[2]int{d.Start, d.End}] = true
	}
	var gone []tokenstore.Span
	for _, d := range dets {
		if !kept[[2]int{d.Start, d.End}] {
			gone = append(gone, tokenstore.Span{Start: d.Start, End: d.End})
		}
	}
	return slices.DeleteFunc(known, func(d Detection) bool { return isName(d) && withinAny(d, gone) })
}

// dropInsideAllowed drops the view's matches that are the tail of one the
// allow list removed: in the Windows path "C:\src\nodejs.org" the text
// has the allowed "nodejs.org", and the view reads "\n" and "odejs.org".
func dropInsideAllowed(viewDets, dets, kept []Detection) []Detection {
	if len(kept) == len(dets) {
		return viewDets
	}
	isKept := make(map[[2]int]bool, len(kept))
	for _, d := range kept {
		isKept[[2]int{d.Start, d.End}] = true
	}
	var gone []Detection
	for _, d := range dets {
		if !isKept[[2]int{d.Start, d.End}] {
			gone = append(gone, d)
		}
	}
	slices.SortFunc(gone, func(a, b Detection) int { return a.Start - b.Start })
	slices.SortStableFunc(viewDets, func(a, b Detection) int { return a.Start - b.Start })
	out := viewDets[:0]
	i, reach := 0, 0 // reach: the furthest end of the gone ones starting before v
	for _, v := range viewDets {
		for ; i < len(gone) && gone[i].Start < v.Start; i++ {
			reach = max(reach, gone[i].End)
		}
		if v.End > reach {
			out = append(out, v)
		}
	}
	return out
}
