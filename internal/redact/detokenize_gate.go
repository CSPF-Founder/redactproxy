package redact

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// Most text Detokenize sees holds no credential placeholder at all, and
// one alternation of every tokenPatterns entry (what Detokenize ran
// before; see detokenize_reference_test.go) can't skip ahead to one:
// every alternative may start with a boundary class, so Go's matcher
// steps through every byte with the whole alternation live, about
// 0.5 MB/s. Every tokenPatterns
// entry needs a fixed piece of text ("FAKE-PASSWORD-", "tok-bearer-"),
// though, and a pattern whose piece isn't in the text can't match there.
// So Detokenize first checks which pieces are present and runs only
// those patterns; with none present it does nothing. Leaving out
// patterns that can't match anywhere in the text doesn't change which
// match wins anywhere.

// tokenLiteral is a fixed piece of text every match of one tokenPatterns
// entry contains. fold is set for a case-insensitive pattern.
type tokenLiteral struct {
	text string
	fold bool
}

// requiredLiteral returns the longest literal that sits directly in the
// pattern's top-level sequence, so every match contains it; ok is false
// when there is none.
func requiredLiteral(pattern string) (tokenLiteral, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return tokenLiteral{}, false
	}
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	var best tokenLiteral
	for _, s := range subs {
		if s.Op != syntax.OpLiteral {
			continue
		}
		if lit := string(s.Rune); len(lit) > len(best.text) {
			best = tokenLiteral{text: lit, fold: s.Flags&syntax.FoldCase != 0}
		}
	}
	return best, best.text != ""
}

// tokenPatternLiterals holds requiredLiteral for each tokenPatterns
// entry, in the same order. A pattern without one is refused at start:
// it would have to run on every text, which is what this avoids.
var tokenPatternLiterals = func() []tokenLiteral {
	if len(tokenPatterns) > 64 {
		panic("detokenize: more than 64 tokenPatterns; widen the pattern mask")
	}
	out := make([]tokenLiteral, len(tokenPatterns))
	for i, re := range tokenPatterns {
		lit, ok := requiredLiteral(re.String())
		if !ok {
			panic("detokenize: no fixed text in token pattern " + re.String())
		}
		out[i] = lit
	}
	return out
}()

// containsLiteral reports whether text contains lit, ignoring ASCII case
// when lit.fold is set.
func containsLiteral(text string, lit tokenLiteral) bool {
	if !lit.fold {
		return strings.Contains(text, lit.text)
	}
	n := len(lit.text)
	first := lit.text[:1]
	firsts := strings.ToLower(first) + strings.ToUpper(first)
	for i := 0; i+n <= len(text); {
		j := strings.IndexAny(text[i:], firsts)
		if j < 0 || i+j+n > len(text) {
			return false
		}
		if strings.EqualFold(text[i+j:i+j+n], lit.text) {
			return true
		}
		i += j + 1
	}
	return false
}

// tokenPatternMask returns a bit per tokenPatterns entry whose literal is
// in text.
func tokenPatternMask(text string) uint64 {
	var mask uint64
	fake := strings.Contains(text, "FAKE") // one search for the many with it
	for i, lit := range tokenPatternLiterals {
		if !fake && !lit.fold && strings.Contains(lit.text, "FAKE") {
			continue
		}
		if containsLiteral(text, lit) {
			mask |= 1 << i
		}
	}
	return mask
}

// Even with only the present patterns, an alternation whose alternatives
// start with a boundary class runs at about 4 MB/s, since Go's matcher
// cannot jump to a fixed prefix. So each pattern is matched by its core,
// the part after the boundary, which usually starts with fixed text Go
// can jump to, and the boundary is checked in code. tokenMatches gives
// the same matches the old alternation gave, in the same order.

// boundaryCore is one detokenize pattern split into its core and whether
// a boundary (start of text, or a character other than an ASCII letter or
// digit) must come before it. word is the zero-width form, a leading \b:
// the character before must not be an ASCII letter, digit or "_", and is
// not part of the match. end asks for the same as boundary after the core.
type boundaryCore struct {
	re       *regexp.Regexp
	boundary bool
	word     bool
	end      bool
}

func splitBoundary(pattern string) boundaryCore {
	if rest, ok := strings.CutPrefix(pattern, `(?i)\b`); ok {
		return boundaryCore{re: regexp.MustCompile(`(?i)` + rest), word: true}
	}
	if rest, ok := strings.CutPrefix(pattern, `\b`); ok {
		return boundaryCore{re: regexp.MustCompile(rest), boundary: true}
	}
	return boundaryCore{re: regexp.MustCompile(pattern)}
}

// tokenPatternCores holds each tokenPatterns entry as a boundaryCore, in
// the same order. Each is compiled on its own, so Razorpay's "(?i)" stays
// with Razorpay (in one alternation it had to be fenced into a group).
// Razorpay's \b comes after "(?i)" and is taken over as the zero-width
// form, so that it too sees a token after an escape ("%3Drzp_live_...").
var tokenPatternCores = func() []boundaryCore {
	out := make([]boundaryCore, len(tokenPatterns))
	for i, re := range tokenPatterns {
		out[i] = splitBoundary(re.String())
	}
	return out
}()

// tokenSpan is one match: the token at [start, end), found by pattern
// idx; from is where the old alternation's match began, at the boundary
// character before the token when the pattern takes one.
type tokenSpan struct {
	from, start, end, idx int
}

// candidates lists every place c matches in text with its boundary met.
func (c boundaryCore) candidates(text string, idx int, out []tokenSpan) []tokenSpan {
	for pos := 0; pos < len(text); {
		loc := c.re.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		pos = start + 1
		if end == start {
			continue
		}
		if c.end && end < len(text) && isAlnumByte(text[end]) && !startsWithScheme(text[end:]) {
			continue
		}
		from := start
		if c.word && start > 0 {
			if b := text[start-1]; (b == '_' || isAlnumByte(b)) && !afterEscape(text, start) {
				continue
			}
		}
		if c.boundary && start > 0 {
			// An escape or a placeholder ends in one of these, so nothing
			// else needs the longer look at what is before.
			b := text[start-1]
			if maybe := isAlnumByte(b) || b == '-' || b == '$'; !maybe || !afterEscape(text, start) {
				if isAlnumByte(b) {
					continue
				}
				_, size := utf8.DecodeLastRuneInString(text[:start])
				from = start - size
			}
		}
		out = append(out, tokenSpan{from, start, end, idx})
	}
	return out
}

// pickMatches keeps the matches a leftmost-first alternation would make,
// scanning left to right without overlap: the earliest start, and on a
// tie the pattern listed first.
func pickMatches(cands []tokenSpan) []tokenSpan {
	slices.SortFunc(cands, func(a, b tokenSpan) int {
		if a.from != b.from {
			return a.from - b.from
		}
		return a.idx - b.idx
	})
	var out []tokenSpan
	last := 0
	for _, c := range cands {
		if c.from < last {
			continue
		}
		out = append(out, c)
		last = c.end
	}
	return out
}

// tokenMatches finds the credential placeholders in text, for the
// patterns set in mask (see tokenPatternMask).
func tokenMatches(text string, mask uint64) []tokenSpan {
	var cands []tokenSpan
	for i, c := range tokenPatternCores {
		if mask&(1<<i) != 0 {
			cands = c.candidates(text, i, cands)
		}
	}
	return pickMatches(cands)
}

// coreMatches is tokenMatches for one boundary pattern.
func coreMatches(c boundaryCore, text string) []tokenSpan {
	return pickMatches(c.candidates(text, 0, nil))
}

// replaceSpans replaces each span's token with repl of it.
func replaceSpans(text string, spans []tokenSpan, repl func(string) string) string {
	if len(spans) == 0 {
		return text
	}
	var sb strings.Builder
	last := 0
	for _, m := range spans {
		sb.WriteString(text[last:m.start])
		sb.WriteString(repl(text[m.start:m.end]))
		last = m.end
	}
	sb.WriteString(text[last:])
	return sb.String()
}

// afterEscape reports whether text[:i] ends in an escape, whose last
// letter or digit is not part of the token after it, or in a placeholder,
// likewise.
func afterEscape(text string, i int) bool {
	return afterPercentEscape(text, i) || afterColorCode(text, i) || afterWrittenEscape(text, i) || afterPlaceholder(text, i)
}

// afterPlaceholder reports whether text[:i] ends in a whole placeholder. A
// value need not end in a letter or digit ("...==", "Winter2024!"), so
// another one may follow it directly, as a shell prompt follows the output
// of base64 -w0; its placeholder does end in one.
func afterPlaceholder(text string, i int) bool {
	// Looked at before every placeholder, so the last byte rules most out:
	// each ends in a letter or digit, but for a key block's "-----" and a
	// machine account's "$".
	if i == 0 || !isAlnumByte(text[i-1]) && text[i-1] != '-' && text[i-1] != '$' {
		return false
	}
	// Before the last character all have hex digits, dashes or colons.
	for j := i - 2; j >= max(0, i-4); j-- {
		if !isHexDigit(text[j]) && text[j] != '-' && text[j] != ':' {
			return false
		}
	}
	return placeholderEndRe.MatchString(text[max(0, i-maxPlaceholderLen):i])
}

// maxPlaceholderLen is no less than the longest placeholder that ends in a
// letter or digit; TestPlaceholderEnd checks it.
const maxPlaceholderLen = 200

// placeholderEndRe matches a self-contained placeholder at the end of a
// text. The other kinds (domain, address, email) stand for values that end
// where a word does, so nothing follows them directly.
var placeholderEndRe = func() *regexp.Regexp {
	alts := []string{usPlaceholderRe.String(), aadhaarPlaceholderRe.String()}
	for _, c := range tokenPatternCores {
		alts = append(alts, "(?:"+c.re.String()+")")
	}
	return regexp.MustCompile("(?:" + strings.Join(alts, "|") + ")$")
}()

// writtenEscapeEndRe matches a backslash escape written out as text
// ("\n", "\u003e", "\x1b[31m") at the end, as unescapedView decodes it.
var writtenEscapeEndRe = regexp.MustCompile(`\\(?:u00[0-7][0-9a-fA-F]|x[0-7][0-9a-fA-F]|[nrt]|(?:u001[bB]|x1[bB]|033|e)\[[0-9;]*m)$`)

func afterWrittenEscape(text string, i int) bool {
	tail := text[max(0, i-24):i]
	return strings.IndexByte(tail, '\\') >= 0 && writtenEscapeEndRe.MatchString(tail)
}

// afterPercentEscape reports whether text[:i] ends in a URL escape
// ("%40", "%2F", or "%2540" encoded twice), whose hex digits are not part
// of the token after it; see skipPercentEscape, which keeps them out of a
// domain on the way out.
func afterPercentEscape(text string, i int) bool {
	if i < 3 || !isHexDigit(text[i-2]) || !isHexDigit(text[i-1]) {
		return false
	}
	return text[i-3] == '%' || i >= 5 && text[i-5:i-2] == "%25"
}

// afterColorCode reports whether text[:i] ends in a terminal color code
// ("\x1b[31m"), whose final "m" is not part of the token after it.
func afterColorCode(text string, i int) bool {
	if i < 3 || text[i-1] != 'm' {
		return false
	}
	j := i - 2
	for j >= 0 && (text[j] == ';' || '0' <= text[j] && text[j] <= '9') {
		j--
	}
	return j >= 1 && text[j] == '[' && text[j-1] == '\x1b'
}
