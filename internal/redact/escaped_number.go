package redact

import (
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// The separators of a number are often escaped: "212&nbsp;736&nbsp;5000" in
// a page, "%28212%29%20736-5000" in a query. The number is found in the
// unescaped view (see viewDetections). Its placeholder has the same digits
// as for the number written plainly, and keeps the escapes between them.
// It is restored through the view as well, also where a model wrote the
// escapes itself.

// writeOver writes now, which is as long as text's view from start on, over
// that part of text. What did not change stays as text has it.
func writeOver(text, view string, at []int, start int, now string) string {
	var b strings.Builder
	for i := range len(now) {
		p := start + i
		if now[i] == view[p] {
			b.WriteString(text[at[p]:at[p+1]])
		} else {
			b.WriteByte(now[i])
		}
	}
	return b.String()
}

// escapedNumber changes d, a number found in text's view with an escape
// inside, to a match in text.
func (e *Engine) escapedNumber(d Detection, text, view string, at []int) Detection {
	from, like := d.Start, view[d.Start:d.End]
	d.Start, d.End = at[d.Start], at[d.End]
	written, typ := text[d.Start:d.End], d.Lookups[0].Type
	if typ == tokenstore.EntityPhone || typ == tokenstore.EntityAadhaar {
		// v1.0.0 stored the number as it was written here.
		if _, ok := e.store.LookupToken(written); ok {
			d.Lookups, d.Format = []lookup{{Real: written, Type: typ}}, nil
			return d
		}
	}
	whole := typ != tokenstore.EntityIntlPhone && len(d.Lookups) == 1 && (typ != tokenstore.EntityMAC || len(like) == 17 || !strings.Contains(like, ":"))
	for i := range len(like) {
		if isAlnumByte(like[i]) && at[from+i+1]-at[from+i] > 1 {
			whole = false // a digit is escaped
		}
	}
	if !whole {
		label := "number"
		if typ == tokenstore.EntityMAC {
			label = "mac"
		}
		d.Lookups, d.Format = []lookup{{Real: written, Type: tokenstore.EntityCustomBlock, label: label}}, nil
		return d
	}
	format := d.Format
	d.Format = func(tokens []string) string {
		now := tokens[0]
		if format != nil {
			now = format(tokens)
		}
		if len(now) != len(like) {
			return now
		}
		return writeOver(text, view, at, from, now)
	}
	return d
}

// inNumber reports whether c can stand in a number or beside one.
func inNumber(c byte) bool {
	return isAlnumByte(c) || strings.IndexByte(" \t\n+-().:", c) >= 0
}

// restoredNumber is a part of a text with an escaped placeholder in it, and
// what it stands for.
type restoredNumber struct {
	start, end int
	real       string
}

// escapedPlaceholders finds the placeholders of numbers with an escape in
// them, and what is right around each.
func (e *Engine) escapedPlaceholders(text string, dbg *debuglog.Logger) (out []restoredNumber) {
	view, at, ok := unescapedView(text)
	if !ok {
		return nil
	}
	for start := 0; start < len(view); start++ {
		if !inNumber(view[start]) {
			continue
		}
		end := start
		for end < len(view) && inNumber(view[end]) {
			end++
		}
		if run := view[start:end]; text[at[start]:at[end]] != run {
			now := run
			for _, restore := range []func(string, *debuglog.Logger) string{
				e.detokenizeIntlPhones, e.detokenizeUSPhones, e.detokenizeCards, e.detokenizeIBANs, e.detokenizeSSNs, e.detokenizeUKPhones, e.detokenizeAadhaar, e.detokenizeMACs,
			} {
				if r := restore(now, dbg); len(r) == len(run) {
					now = r
				}
			}
			if now != run {
				first, last := 0, len(run)
				for now[first] == run[first] {
					first++
				}
				for now[last-1] == run[last-1] {
					last--
				}
				for first > 0 && (isAlnumByte(run[first-1]) || run[first-1] == '(') { // the digits that are the same in both
					first--
				}
				for last < len(run) && isAlnumByte(run[last]) {
					last++
				}
				out = append(out, restoredNumber{at[start+first], at[start+last], writeOver(text, view, at, start+first, now[first:last])})
			}
		}
		start = end
	}
	return out
}

// detokenizeEscapedNumbers restores them.
func (e *Engine) detokenizeEscapedNumbers(text string, dbg *debuglog.Logger) string {
	var b strings.Builder
	last := 0
	for _, n := range e.escapedPlaceholders(text, dbg) {
		b.WriteString(text[last:n.start] + n.real)
		last = n.end
	}
	if last == 0 {
		return text
	}
	return b.String() + text[last:]
}
