package redact

import (
	"encoding/base64"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Kubernetes secrets, config files piped through base64 and PowerShell's
// -EncodedCommand carry client data no detector sees. This file finds
// base64 text, decodes it and runs the detectors on the result. If they
// find anything, the whole run becomes one opaque placeholder: re-encoding
// a redacted text would shift every character after the change, and the
// original bytes could not be restored from it. The placeholder stands for
// the run exactly as written.
//
// One level only: base64 inside base64 is not looked at, nor hex, gzip or
// anything encrypted.

// CategoryEncoded and SubcategoryBase64 name the category that switches
// this off (rules disable encoded.base64).
const (
	CategoryEncoded   = "encoded"
	SubcategoryBase64 = "base64"
)

// Base64Warning is shown wherever the category is switched off.
const Base64Warning = "Client data inside base64 will be sent to the provider as it is."

// base64Detector stands for the check in the detector list, so that it is
// a category like any other. It finds nothing itself: the check needs the
// engine, for the other detectors, the allow list and the known values;
// see Engine.addBase64.
type base64Detector struct{}

func (base64Detector) Detect(string) ([]Detection, error) { return nil, nil }

func (e *Engine) checksBase64() bool {
	return slices.ContainsFunc(*e.detectors.Load(), func(d Detector) bool { _, ok := d.(base64Detector); return ok })
}

const minBase64Run = 24

// maxBase64Chars bounds how much of one run is decoded, in base64
// characters: 1 MiB of text. A multiple of 4; a variable for the tests.
var maxBase64Chars = (1 << 20) / 3 * 4

// base64Class says what a byte is to a base64 run.
var base64Class = func() (t [256]byte) {
	for c := range t {
		switch {
		case isAlnumByte(byte(c)):
			t[c] = 1
		case c == '+' || c == '/':
			t[c] = 2 // standard alphabet
		case c == '-' || c == '_':
			t[c] = 4 // URL alphabet
		}
	}
	return t
}()

// base64Piece is one unbroken stretch of base64 characters in a text, with
// its padding. n counts its characters, without padding and without the
// backslashes of a "\/", as JSON writes a slash.
type base64Piece struct {
	start, end int
	n          int
	class      byte // the base64Class values seen, or-ed
	padded     bool
	slashEsc   bool
}

// pieceAt reads the piece starting at i.
func pieceAt(text string, i int) base64Piece {
	p := base64Piece{start: i}
	for i < len(text) {
		if c := base64Class[text[i]]; c != 0 {
			p.class |= c
			p.n++
			i++
			continue
		}
		if text[i] != '\\' {
			break
		}
		j := i
		for j < len(text) && j-i < 3 && text[j] == '\\' {
			j++
		}
		if j == len(text) || text[j] != '/' {
			break
		}
		p.class |= 2
		p.slashEsc = true
		p.n++
		i = j + 1
	}
	for k := 0; k < 2 && p.n > 0 && i < len(text) && text[i] == '='; k++ {
		i++
		p.padded = true
	}
	p.end = i
	return p
}

// chars appends the piece's characters in the standard alphabet.
func (p base64Piece) chars(dst []byte, text string) []byte {
	s := strings.TrimRight(text[p.start:p.end], "=")
	if p.class&4 == 0 && !p.slashEsc {
		return append(dst, s...)
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
		case '-':
			dst = append(dst, '+')
		case '_':
			dst = append(dst, '/')
		default:
			dst = append(dst, c)
		}
	}
	return dst
}

// base64LineRe is a line break, written out or real, and what may stand
// before the base64 on the next line: indentation, or a line number as
// cat -n, grep -n and the agents' file tools print it (group 1).
var base64LineRe = regexp.MustCompile(`^(?:\r?\n|(?:\\{1,2}r)?\\{1,2}n)[ \t]*(\d{1,7}(?:[ \t]*[→|:][ \t]*|\t[ \t]*|[ \t]+|\\{1,2}t))?`)

// base64Run is base64 text to decode as one: a piece, or the pieces of
// consecutive lines. With line numbers between them each piece is replaced
// on its own.
type base64Run struct {
	pieces   []base64Piece
	numbered bool
}

// spans returns the stretches of text to replace.
func (r base64Run) spans() [][2]int {
	if !r.numbered {
		return [][2]int{{r.pieces[0].start, r.pieces[len(r.pieces)-1].end}}
	}
	out := make([][2]int, len(r.pieces))
	for i, p := range r.pieces {
		out[i] = [2]int{p.start, p.end}
	}
	return out
}

// base64Texts calls found with every base64 run in text that decodes to
// text, and what it decodes to. cut is set when only the run's first part
// was decoded. It reads the text once; each run is decoded at most a few
// times over, and one that is no text is given up after its first bytes.
func base64Texts(text string, found func(run base64Run, decoded string, cut bool)) {
	try := func(r base64Run, nearly bool) bool {
		decoded, cut, ok := decodeBase64Run(text, r, nearly)
		if ok {
			found(r, decoded, cut)
		}
		return ok
	}
	for i := 0; i < len(text); {
		if text[i] == '\\' {
			// An escape's letter ("\n", "\t") belongs to no run.
			if i+1 < len(text) && text[i+1] != '/' && text[i+1] != '\\' {
				i++
			}
			i++
			continue
		}
		if text[i] == '%' && i+2 < len(text) && isHexDigit(text[i+1]) && isHexDigit(text[i+2]) {
			i += 3 // nor do a URL escape's digits
			continue
		}
		if base64Class[text[i]] == 0 {
			i++
			continue
		}
		first := pieceAt(text, i)
		i = first.end
		if first.n < minBase64Run {
			continue
		}
		run := wrappedRun(text, first)
		last := run.pieces[len(run.pieces)-1]
		if try(run, false) {
			i = last.end
			continue
		}
		if n := len(run.pieces); n > 1 {
			i = last.end
			// The last line may be an ordinary word after the base64, unless
			// it decodes to nearly text as well.
			_, _, more := decodeBase64Run(text, base64Run{pieces: run.pieces[n-1:]}, true)
			if !last.padded && !more && try(base64Run{run.pieces[:n-1], run.numbered}, false) {
				i = last.start
				continue
			}
			// Separate values, one per line. Most must be text then: a
			// certificate is one binary run, where a line that happens to
			// hold a URL is no value of its own.
			var texts []base64Hit
			long := 0
			for _, p := range run.pieces {
				if p.n < minBase64Run {
					continue
				}
				long++
				r := base64Run{pieces: []base64Piece{p}}
				if decoded, cut, ok := decodeBase64Run(text, r, false); ok {
					texts = append(texts, base64Hit{run: r, decoded: decoded, cut: cut})
				}
			}
			if 2*len(texts) > long {
				for _, h := range texts {
					found(h.run, h.decoded, h.cut)
				}
			} else {
				try(run, true)
			}
			continue
		}
		if part, ok := joinedBase64(text, first); ok {
			if try(base64Run{pieces: []base64Piece{part}}, false) {
				continue
			}
		}
		try(run, true)
	}
}

// joinedWordRe is an ordinary word as paths and names hold it.
var joinedWordRe = regexp.MustCompile(`^(?:[a-z0-9]*|[A-Z]?[a-z]+|[A-Z]+)$`)

// joinedBase64 returns the base64 in a piece that joins it to ordinary
// words, as "/", "+", "-" and "_" do: "/export/QWxhZGRpbjpv...",
// "key-QWxhZGRpbjo+...". Everything else in the piece must be a word: a
// stretch of a binary run can decode to text by chance, and part of a run
// is never replaced.
func joinedBase64(text string, p base64Piece) (part base64Piece, ok bool) {
	if p.class&6 == 0 || p.slashEsc {
		return part, false
	}
	body := strings.TrimRight(text[p.start:p.end], "=")
	for _, seps := range []string{"-_", "/+", "-_/+"} {
		if !strings.ContainsAny(body, seps) {
			continue
		}
		at, n := -1, 0
		for i := 0; i <= len(body); {
			j := strings.IndexAny(body[i:], seps)
			if j < 0 {
				j = len(body) - i
			}
			if j >= minBase64Run {
				if at >= 0 {
					at = -1
					break // two long parts: a binary run, or names
				}
				at, n = i, j
			} else if !joinedWordRe.MatchString(body[i : i+j]) {
				at = -1
				break
			}
			i += j + 1
		}
		if at < 0 {
			continue
		}
		part = pieceAt(text[:p.start+at+n], p.start+at)
		if at+n == len(body) {
			part.end, part.padded = p.end, p.padded
		}
		return part, true
	}
	return part, false
}

// wrappedRun returns the run first starts: with the lines after it, if
// they carry on the same base64, all as long as the first but the last.
func wrappedRun(text string, first base64Piece) base64Run {
	run := base64Run{pieces: []base64Piece{first}}
	prev := first
	for !prev.padded && prev.n == first.n {
		c := byte(0)
		if prev.end < len(text) {
			c = text[prev.end]
		}
		if c != '\n' && c != '\r' && c != '\\' {
			break
		}
		m := base64LineRe.FindStringSubmatchIndex(text[prev.end:min(len(text), prev.end+80)])
		if m == nil {
			break
		}
		numbered := m[2] >= 0
		if len(run.pieces) > 1 && numbered != run.numbered {
			break
		}
		at := prev.end + m[1]
		if at >= len(text) || base64Class[text[at]] == 0 {
			break
		}
		next := pieceAt(text, at)
		if next.n > first.n {
			break
		}
		run.numbered = numbered
		run.pieces = append(run.pieces, next)
		prev = next
	}
	return run
}

// decodeBase64Run decodes run, or its first part if it is very long. ok is
// false unless the result is text or, with nearly set, all but text.
func decodeBase64Run(text string, run base64Run, nearly bool) (decoded string, cut, ok bool) {
	size := 0
	for _, p := range run.pieces {
		size += p.n
	}
	chars := make([]byte, 0, min(size, 256))
	next := 0
	fill := func(want int) {
		for next < len(run.pieces) && len(chars) < want {
			p := run.pieces[next]
			if len(run.pieces) == 1 && p.end-p.start > 4*want {
				p.end = p.start + 4*want // enough even with every "/" escaped
			}
			chars = p.chars(chars, text)
			next++
		}
	}
	const probe = 64
	fill(probe + 4)
	offset, tries := -1, 4
	if nearly {
		tries = 8
	}
	for n := range tries {
		skip := n % 4
		// A run cut at the front, or glued to a character before it, starts
		// inside a group of four.
		if skip > 0 && size < 40 {
			continue
		}
		head := chars[min(skip, len(chars)):]
		if len(head) > probe {
			head = head[:probe]
		}
		if _, good := textFromBase64(head, true, n >= 4); good {
			offset = skip
			break
		}
	}
	if offset < 0 {
		return "", false, false
	}
	next, chars = 0, chars[:0]
	fill(maxBase64Chars + offset)
	chars = chars[offset:]
	if cut = size-offset > maxBase64Chars; cut {
		chars = chars[:min(len(chars), maxBase64Chars)]
	}
	decoded, ok = textFromBase64(chars, cut, nearly)
	return decoded, cut, ok
}

// textFromBase64 decodes chars and reports whether the result is text:
// UTF-8, or the UTF-16LE that PowerShell's -EncodedCommand takes. A
// character cut in two at the end is dropped if partial is set or the run
// itself is cut off there.
//
// With nearly set a few other bytes are accepted too; see nearlyText.
func textFromBase64(chars []byte, partial, nearly bool) (string, bool) {
	rest := len(chars) % 4
	if rest == 1 {
		chars = chars[:len(chars)-1] // cut inside a group
	}
	data := make([]byte, base64.RawStdEncoding.DecodedLen(len(chars)))
	n, err := base64.RawStdEncoding.Decode(data, chars)
	if err != nil || n == 0 {
		return "", false
	}
	data = data[:n]
	if s, ok := plainText(data, partial || rest != 0); ok {
		return s, true
	}
	if s, ok := utf16Text(data); ok || !nearly {
		return s, ok
	}
	return nearlyText(data)
}

// nearlyText accepts data that is text but for a few bytes, at most one in
// eight: a Windows-1252 or Latin-1 "é", a stray control character, or the
// NULs between the entries of /proc/self/environ, which become line
// breaks. Images, archives and certificates are far from that.
func nearlyText(data []byte) (string, bool) {
	var b strings.Builder
	b.Grow(len(data))
	odd := 0
	for i := 0; i < len(data); {
		c := data[i]
		r, size := rune(c), 1
		switch {
		case c == 0:
			odd++
			r = '\n'
		case isControl(uint16(c)):
			odd++
			r = ' '
		case c >= utf8.RuneSelf:
			if r, size = utf8.DecodeRune(data[i:]); size == 1 {
				odd++
				r = windows1252(c)
			}
		}
		b.WriteRune(r)
		i += size
	}
	return b.String(), len(data) > 0 && 8*odd <= len(data)
}

// windows1252 is the character byte c, 0x80 or above, stands for in
// Windows-1252, which is Latin-1 from 0xA0 on.
func windows1252(c byte) rune {
	if c >= 0xa0 {
		return rune(c)
	}
	return []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")[c-0x80]
}

func plainText(data []byte, partial bool) (string, bool) {
	for cut := 0; partial && cut < 3 && len(data) > 0; cut++ {
		if r, size := utf8.DecodeLastRune(data); r != utf8.RuneError || size != 1 {
			break
		}
		data = data[:len(data)-1]
	}
	for _, c := range data {
		if isControl(uint16(c)) {
			return "", false
		}
	}
	if !utf8.Valid(data) || len(data) == 0 {
		return "", false
	}
	return string(data), true
}

// utf16Text reads data as UTF-16LE. Nearly any bytes are valid as that, so
// at least half of it must be ASCII.
func utf16Text(data []byte) (string, bool) {
	units := make([]uint16, 0, len(data)/2)
	ascii := 0
	for i := 0; i+1 < len(data); i += 2 {
		u := uint16(data[i]) | uint16(data[i+1])<<8
		if u == 0xfeff && i == 0 {
			continue
		}
		if isControl(u) {
			return "", false
		}
		if u < 0x80 {
			ascii++
		}
		units = append(units, u)
	}
	if len(units) == 0 || 2*ascii < len(units) {
		return "", false
	}
	return string(utf16.Decode(units)), true
}

// isControl reports a control character that text does not hold.
func isControl(c uint16) bool {
	return c < ' ' && (c < '\t' || c > '\r') && c != 0x1b || c == 0x7f
}

// base64Hit is a run that decodes to text, and the first thing to replace
// in it.
type base64Hit struct {
	run     base64Run
	decoded string
	cut     bool
	first   Found
}

// findBase64 returns the base64 runs of text that hold client data, but
// for those dets cover already (a JWT, a private key, a secret found by
// its label). kept is as for Tokenize: the values that would count if they
// were known.
func (e *Engine) findBase64(text string, dets []Detection) (hits []base64Hit, kept []string, err error) {
	if !e.checksBase64() {
		return nil, nil, nil
	}
	covered := coveredBy(dets)
	var established map[string]bool
	base64Texts(text, func(run base64Run, decoded string, cut bool) {
		if err != nil {
			return
		}
		spans := run.spans()
		if covered(spans[0][0], spans[len(spans)-1][1]) {
			return
		}
		if established == nil {
			established = establishedBy(dets)
		}
		in, unknown, ferr := e.findIn(decoded, established, false)
		if ferr != nil {
			err = ferr
			return
		}
		if len(in) > 0 {
			hits = append(hits, base64Hit{run: run, first: in[0]})
			return
		}
		kept = append(kept, unknown...)
		if cut {
			e.warnBase64Cut()
		}
	})
	return hits, kept, err
}

// coveredBy returns a test for whether one of dets, any that is replaced
// for certain, spans all of [start, end).
func coveredBy(dets []Detection) func(start, end int) bool {
	var certain []Detection
	for _, d := range dets {
		if !d.PreserveIfUnknown {
			certain = append(certain, d)
		}
	}
	slices.SortFunc(certain, func(a, b Detection) int { return a.Start - b.Start })
	reach := make([]int, len(certain)) // the furthest end up to each
	for i, d := range certain {
		reach[i] = d.End
		if i > 0 {
			reach[i] = max(reach[i], reach[i-1])
		}
	}
	return func(start, end int) bool {
		i, _ := slices.BinarySearchFunc(certain, start+1, func(d Detection, s int) int { return d.Start - s })
		return i > 0 && reach[i-1] >= end
	}
}

// establishedBy returns the real values dets make known by being replaced;
// see applyDetectionsOpen.
func establishedBy(dets []Detection) map[string]bool {
	out := map[string]bool{}
	for _, d := range dets {
		if !d.PreserveIfUnknown {
			for _, lk := range d.Lookups {
				out[lk.Real] = true
			}
		}
	}
	return out
}

// addBase64 adds a detection for each base64 run that holds client data,
// and drops those inside or across it: part of a run is never replaced.
func (e *Engine) addBase64(dets []Detection, text string) (out []Detection, kept []string, err error) {
	hits, kept, err := e.findBase64(text, dets)
	if err != nil || len(hits) == 0 {
		return dets, kept, err
	}
	var own []Detection
	for _, h := range hits {
		for _, s := range h.run.spans() {
			own = append(own, simpleDetection(s[0], s[1], text[s[0]:s[1]], tokenstore.EntityCustomBlock))
		}
	}
	own = e.filterAlreadyTokenized(e.filterAllowed(own, text), text)
	return append(slices.DeleteFunc(dets, func(d Detection) bool { return overlapsAny(own, d.Start, d.End) }), own...), kept, nil
}

// overlapsAny reports whether [start, end) overlaps one of dets, which are
// in order and do not overlap each other.
func overlapsAny(dets []Detection, start, end int) bool {
	i, _ := slices.BinarySearchFunc(dets, start+1, func(d Detection, s int) int { return d.End - s })
	return i < len(dets) && dets[i].Start < end
}

// knownAddedInBase64 is knownAddedSinceIn for what text's base64 holds.
func (e *Engine) knownAddedInBase64(text string, since uint64) bool {
	if !e.checksBase64() {
		return false
	}
	added := false
	base64Texts(text, func(_ base64Run, decoded string, _ bool) {
		added = added || e.knownAddedSinceIn(decoded, since)
	})
	return added
}

// SetLogger sets where the engine reports what it could not check.
func (e *Engine) SetLogger(l *slog.Logger) { e.logger.Store(l) }

// warnBase64Cut says, once, that a run was too long to check whole.
func (e *Engine) warnBase64Cut() {
	if l := e.logger.Load(); l != nil && !e.base64CutLogged.Swap(true) {
		l.Warn("a base64 text over 1 MB was checked for client data in its first 1 MB only; the rest was sent unchecked (said once)")
	}
}
