package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// isInvisibleFormatChar reports whether r is a Unicode character with no
// visible glyph of its own -- specifically categories Cf (Format:
// zero-width space/joiner, soft hyphen, word joiner, BOM, every bidi
// control character, invisible math operators, ...) and Mn (Nonspacing
// Mark: variation selectors, combining grapheme joiner, and ordinary
// combining diacritics).
//
// This is a category check, not a hand-picked list of specific code
// points: Cf alone spans dozens of code points across many Unicode
// blocks -- left-to-right/right-to-left marks, every bidi embedding/
// override/isolate control, the Arabic letter mark, the Mongolian vowel
// separator, invisible math operators, and more, beyond the handful
// (ZWSP, ZWNJ, ZWJ, soft hyphen, word joiner, BOM) that come to mind
// first -- so a hand-maintained list is structurally unable to stay
// complete. Using the category directly covers all of them, and any
// future addition to either category, automatically.
//
// Deliberately excludes Zs/Zl/Zp (space/line/paragraph separators --
// NO-BREAK SPACE, U+2028, U+2029): these render as visible whitespace,
// so a human reading text containing one perceives it as separating two
// things, not as one continuous word with an invisible join -- treating
// them as a hard boundary (this function's default, since they're not
// included) is the semantically correct behavior, not a gap.
func isInvisibleFormatChar(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r)
}

// stripInvisibleFormatChars returns a copy of text with every character
// isInvisibleFormatChar reports true for removed, plus origOffset such
// that origOffset[i] is the byte position in the ORIGINAL text
// corresponding to byte i of the returned copy. origOffset has
// len(stripped)+1 entries so the position right after the last byte is
// also recoverable (needed when a match ends at the very end of the
// stripped text).
//
// A nil origOffset means "identity": stripped IS text, nothing was
// removed, and byte i of one is byte i of the other. That's the case for
// any all-ASCII input, which every invisible character this strips is by
// definition not (they're all multi-byte), and which the overwhelming
// majority of scanned text is. It matters because the offset table costs
// 8 bytes per input byte: building one for a megabyte of ordinary nmap
// output meant 8 MB of []int, per detector, per call, to describe a
// mapping that is just i -> i. See mapCleanOffset for the reading half.
func stripInvisibleFormatChars(text string) (stripped string, origOffset []int) {
	if isASCII(text) {
		return text, nil
	}
	b := make([]byte, 0, len(text))
	origOffset = make([]int, 0, len(text)+1)
	i := 0
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if isInvisibleFormatChar(r) {
			i += size
			continue
		}
		for k := range size {
			origOffset = append(origOffset, i+k)
			b = append(b, text[i+k])
		}
		i += size
	}
	origOffset = append(origOffset, len(text))
	return string(b), origOffset
}

// isASCII reports whether text is entirely single-byte (< 0x80)
// characters, in which case it can contain no invisible format character
// (every code point in Cf and Mn is above U+007F) and needs no stripping
// or offset mapping at all.
func isASCII(text string) bool {
	for i := range len(text) {
		if text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// domainCandidate is one domain-shaped span found in some original text.
// Detection, validation, and final redaction each need a DIFFERENT view
// of it:
//   - Clean (invisible characters removed) is what public-suffix/TLD
//     validation must run against -- golang.org/x/net/publicsuffix does
//     its own dot-splitting and suffix lookup, which an embedded
//     invisible character breaks the same way the ASCII-only regex used
//     to (e.g. a trailing bidi mark turns "com" into an unrecognized
//     "com<U+202C>").
//   - ToOrig maps a byte offset WITHIN Clean back to the corresponding
//     byte offset in the ORIGINAL text, so whichever sub-span of Clean
//     validation decides is the real "registrable" domain (which may be
//     shorter than the whole candidate -- see domainDetector.Detect's
//     shortening-retry loop) can be translated back to the exact
//     original bytes for both the redaction span and the value actually
//     stored as the token's real value.
//
// Deliberately does NOT extend a match through an invisible/format
// character sitting immediately OUTSIDE it (before the start or after
// the end) the way it does for one sitting INSIDE it (between two real
// characters, which the byte-range [ToOrig(0), ToOrig(len(Clean)))
// already includes automatically, no special-casing needed): an
// invisible character adjacent to, but not between, two real domain
// characters is indistinguishable from wrapper/decoration -- the same
// role quotes, backticks, or a directional-override pair play when they
// visibly surround a value -- and this codebase already leaves that kind
// of surrounding punctuation outside the redacted span rather than
// swallowing it (see accidental_leak_test.go's markdown-code-span and
// curly-quote cases). Extending into such a run is also unsafe on its
// own terms: a domain wrapped in a RIGHT-TO-LEFT OVERRIDE / POP
// DIRECTIONAL FORMATTING pair would fold the trailing mark into the
// stored real value, which then no longer matches the plain ".com" the
// domain's own structure-preserving format() reconstruction re-appends
// as literal text on tokenize -- producing a doubled suffix on
// detokenize (".com<U+202C>.com"). Leaving the wrapping marks as literal
// text immediately outside the token, same as quotes, avoids that while
// still finding and redacting the domain inside correctly.
type domainCandidate struct {
	Clean  string
	ToOrig func(cleanOffset int) int
	// JoinedAfter is set when a "_" follows directly: a file named after a
	// host ("scan_portal.acme.com_80.txt"), but also code ("self.org_id").
	JoinedAfter bool
}

// urlSchemes are the schemes that end a host written right before them,
// longer ones first where one starts with another.
const urlSchemes = `https?|ftps?|sftp|ssh|ldaps?|smb|wss?|rdp|vnc|telnet|file|git|svn|nfs|mysql|mssql|postgres(?:ql)?|mongodb|rediss?|amqps?|mqtt|jdbc|imaps?|smtps?|rtsp|sips?|tcp|udp`

var (
	schemeAtEndRe   = regexp.MustCompile(`(?i)^(.*?[^.])(?:` + urlSchemes + `)$`)
	schemeAtStartRe = regexp.MustCompile(`(?i)^(?:` + urlSchemes + `)(?::|%(?:25)?3A)`)
)

// startsWithScheme reports whether s starts with a URL's scheme and ":".
func startsWithScheme(s string) bool {
	return schemeAtStartRe.MatchString(s[:min(len(s), 16)])
}

// beforeScheme returns the length of host without the scheme of the URL
// that follows it: "acme.comhttps", with "://" after it, is a host and the
// start of the next URL, with nothing between them.
func beforeScheme(host string) int {
	dot := strings.LastIndexByte(host, '.')
	if m := schemeAtEndRe.FindStringSubmatchIndex(host[dot+1:]); m != nil {
		return dot + 1 + m[3]
	}
	return len(host)
}

// domainLabelUnicodeRe finds every domain-shaped span in text. It is
// THE domain-candidate pattern (findDomainCandidates is the only way
// domainDetector ever sees a candidate); there is deliberately no
// separate ASCII-only variant kept alongside it, since a second copy of
// this grammar is a second thing to keep in sync with the boundary rules
// below.
//
// Two things about its shape carry hard-won history:
//
// The leading boundary is a capture group wrapped in
// (?:^|[^\p{Latin}\p{N}]), not a plain \b, and deliberately excludes "-"
// from the negated class -- found from a real leak: RE2's \b treats "_"
// as a word character, so a domain glued directly onto a preceding
// identifier via underscore (e.g. a locally-created filename like
// "hdr_widgetcorp-fixture.com", a genuinely common pattern for a
// captured-response dump) never gets a \b to fire on, and the ENTIRE
// domain, not just a fragment, was invisible to this regex. "-" stays
// out of the negated class specifically to preserve behavior for a
// domain hyphen-glued to another identifier (e.g. "get-crt.sh"), which
// already worked correctly under \b (hyphen was never a word character).
// findDomainCandidates reads the capture group's own indices (not the
// whole match's) so the consumed boundary character is never included in
// the candidate. Every detokenize pattern in engine.go uses this same
// underscore-safe boundary, for the same reason.
//
// The label character class is widened from ASCII-only ([A-Za-z0-9]) to
// Latin script (\p{Latin}\p{N}) -- e.g. "münchen-realtest.de" matches as
// ONE complete label instead of being truncated to "nchen-realtest.de"
// at the non-ASCII "ü".
//
// Deliberately scoped to \p{Latin}, not the much broader \p{L} (every
// Unicode letter): CJK, Japanese, and Arabic script don't use
// inter-word spacing the way Latin-script text does, so under \p{L} an
// ASCII domain touching such prose with no space boundary between them
// matches as ONE "domain" spanning the whole surrounding sentence (e.g.
// "这是一个重要的网站example.com请访问谢谢" as a single match). Real
// international domains encountered in practice are overwhelmingly
// Latin-script-with-diacritics (German, French, Spanish, Nordic,
// Turkish, Portuguese, ...); restricting to \p{Latin} covers those while
// leaving CJK/Arabic/Cyrillic/Greek prose exactly as unaffected as
// plain ASCII matching already leaves it.
var domainLabelUnicodeRe = regexp.MustCompile(`(?:^|[^\p{Latin}\p{N}])([\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?(?:\.[\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?)*\.[\p{Latin}]{2,24})\b`)

// mapCleanOffset translates cleanOffset (a byte position relative to the
// start of some match in the stripped copy, base+cleanOffset being its
// absolute position there) back to the ORIGINAL text. A nil offsets
// means the identity mapping; see stripInvisibleFormatChars.
//
// Deliberately NOT simply offsets[base+cleanOffset]: that value is the
// original position of the NEXT byte the stripped copy actually kept,
// which for a non-zero cleanOffset sitting right before a trailing
// invisible/format run silently walks past that entire run to whatever
// real content follows it -- e.g. for "com<U+202C> -- please" this would
// resolve to the position of the space after "<U+202C> -- please",
// pulling the wrapper mark into whatever span this offset is meant to
// end. Using the position of the LAST byte actually consumed, plus one,
// stops exactly after that byte instead. cleanOffset 0 (the very start
// of a match) has no "previous byte" to anchor on and needs no such care
// -- offsets[base] is already exactly the first real byte's own position.
func mapCleanOffset(offsets []int, base, cleanOffset int) int {
	if offsets == nil {
		return base + cleanOffset
	}
	if cleanOffset == 0 {
		return offsets[base]
	}
	return offsets[base+cleanOffset-1] + 1
}

// findDomainCandidates finds every domain-shaped span in text, including
// ones a plain ASCII/Latin-only regex pass would miss or truncate due to
// an invisible/format character sitting BETWEEN two real domain
// characters (e.g. "münchen<ZWSP>realtest.de").
func findDomainCandidates(text string) []domainCandidate {
	stripped, offsets := stripInvisibleFormatChars(text)
	matches := domainLabelUnicodeRe.FindAllStringSubmatchIndex(stripped, -1)
	out := joinedDomainCandidates(stripped, offsets)
	if strings.Contains(stripped, "0.") {
		for _, loc := range nmapDomainRe.FindAllStringSubmatchIndex(stripped, -1) {
			start, end := loc[2], loc[3]
			out = append(out, domainCandidate{
				Clean:  stripped[start:end],
				ToOrig: func(cleanOffset int) int { return mapCleanOffset(offsets, start, cleanOffset) },
			})
		}
	}
	if matches == nil {
		return out
	}
	out = slices.Grow(out, len(matches))
	for _, loc := range matches {
		groupStart, groupEnd := loc[2], loc[3]
		if groupStart < 0 {
			continue // no capture (shouldn't happen -- domainLabelUnicodeRe always captures on match)
		}
		groupStart = skipPercentEscape(stripped, groupStart, groupEnd)
		if strings.HasPrefix(stripped[groupEnd:], "://") {
			groupEnd = groupStart + beforeScheme(stripped[groupStart:groupEnd])
		}
		out = append(out, domainCandidate{
			Clean:  stripped[groupStart:groupEnd],
			ToOrig: func(cleanOffset int) int { return mapCleanOffset(offsets, groupStart, cleanOffset) },
		})
	}
	return out
}

// nmapDomainRe finds the domain in what nmap prints for an LDAP server,
// which has a "0." glued to it: "(Domain: acme.local0., Site: Default)".
var nmapDomainRe = regexp.MustCompile(`(?i)\bDomain: ?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})0\.`)

// joinedDomainRe is domainLabelUnicodeRe for a whole string.
var joinedDomainRe = regexp.MustCompile(`^[\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?(?:\.[\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?)*\.[\p{Latin}]{2,24}$`)

// joinedDomainCandidates finds the domains with a "_" right after them,
// which is a word character, so domainLabelUnicodeRe's \b does not match
// there. Looked for from each "_" backwards.
func joinedDomainCandidates(s string, offsets []int) (out []domainCandidate) {
	for from := 0; ; {
		i := strings.IndexByte(s[from:], '_')
		if i < 0 {
			return out
		}
		end := from + i
		from = end + 1
		start, dots := end, 0
		for start > 0 && end-start < 255 {
			r, size := utf8.DecodeLastRuneInString(s[:start])
			if r == '.' {
				dots++
			} else if r != '-' && !unicode.IsDigit(r) && !unicode.Is(unicode.Latin, r) {
				break
			}
			start -= size
		}
		if dots == 0 {
			continue
		}
		start += len(s[start:end]) - len(strings.TrimLeft(s[start:end], ".-"))
		start = skipPercentEscape(s, start, end)
		if !joinedDomainRe.MatchString(s[start:end]) {
			continue
		}
		out = append(out, domainCandidate{
			Clean:       s[start:end],
			ToOrig:      func(cleanOffset int) int { return mapCleanOffset(offsets, start, cleanOffset) },
			JoinedAfter: true,
		})
	}
}

// skipPercentEscape moves start past the two hex digits of a URL escape
// the candidate begins with: in "jdoe%40acme.com" or "https%3A%2F%2Facme.com"
// the "%" ends the match before it, so the escape's digits would
// otherwise be glued onto the domain ("40acme.com"), which a block rule
// for acme.com does not match. "%2540" (encoded twice) is skipped whole.
func skipPercentEscape(s string, start, end int) int {
	for start > 0 && s[start-1] == '%' || start >= 3 && s[start-3:start] == "%25" {
		if end-start < 4 || !isHexDigit(s[start]) || !isHexDigit(s[start+1]) || !strings.Contains(s[start+2:end], ".") {
			break
		}
		start += 2
	}
	return start
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// emailUnicodeRe is emailRe with only the DOMAIN portion widened to
// Latin script, for the same reason and with the same \p{Latin} scoping
// as domainLabelUnicodeRe -- an email's domain is just a domain, so it
// needs the identical IDN support. The local part (before "@") is left
// ASCII-only, matching current behavior: internationalized local parts
// (RFC 6531) exist but are rare enough in practice, relative to how
// mainstream IDN domains already are, that widening them wasn't in
// scope for this fix.
var emailUnicodeRe = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?(?:\.[\p{Latin}\p{N}](?:[\p{Latin}\p{N}-]{0,61}[\p{Latin}\p{N}])?)+\b`)

// joinedEmailRe is what stands between the "@"s of two addresses with only
// a "_", "-", "." or "+" between them.
var joinedEmailRe = regexp.MustCompile(`@([\p{Latin}\p{N}.-]+\.[\p{Latin}\p{N}._+-]+)@`)

// maxDomainLen is the longest a domain name may be (RFC 1035).
const maxDomainLen = 253

// joinedEmailCuts returns where one address ends and the next begins in
// "a@acme.com_b@acme.com": the offset of the character between them. Every
// such character may also stand in a name or, but for "_" and "+", in a
// host, so emailUnicodeRe cannot tell: the longest real domain decides.
func joinedEmailCuts(s string) (cuts []int) {
	if strings.Count(s, "@") < 2 {
		return nil
	}
	for from := 0; from < len(s); {
		m := joinedEmailRe.FindStringSubmatchIndex(s[from:])
		if m == nil {
			return cuts
		}
		start, end := from+m[2], from+m[3]
		from = end // the second "@" may start the next pair
		mid := strings.ToLower(s[start:end])
		if len(mid) != end-start {
			continue
		}
		isDomain := func(d string) bool {
			if len(d) > maxDomainLen || strings.ContainsAny(d, "_+") {
				return false
			}
			_, _, ok := domainReplacement(d)
			return ok
		}
		if isDomain(mid) {
			continue // "a@acme.co.uk@": one address
		}
		for k := min(len(mid)-2, maxDomainLen); k > 0; k-- {
			if strings.IndexByte("_-.+", mid[k]) >= 0 && isDomain(mid[:k]) {
				cuts = append(cuts, start+k)
				break
			}
		}
	}
	return cuts
}

// emailNameStart moves the start of a match past what is not part of the
// name: a URL escape ("%40jane@acme.com"), and, right after a letter or
// digit, the separator. A placeholder there would be glued to it.
func emailNameStart(s string, start, end int) int {
	at := start
	for at+3 < end && s[at] == '%' && isHexDigit(s[at+1]) && isHexDigit(s[at+2]) {
		at += 3
		if s[at-2:at] == "25" && at+2 < end && isHexDigit(s[at]) && isHexDigit(s[at+1]) {
			at += 2
		}
	}
	for at+1 < end && start > 0 && isAlnumByte(s[start-1]) && strings.IndexByte("._%+-", s[at]) >= 0 {
		at++
	}
	if s[at] == '@' {
		return start
	}
	return at
}

// findEmailCandidates mirrors findDomainCandidates for emailUnicodeRe --
// same strip-for-detection/map-back-to-original mechanism -- but the
// whole match IS the candidate (no separate capture group; emailUnicodeRe has none).
func findEmailCandidates(text string) []domainCandidate {
	stripped, offsets := stripInvisibleFormatChars(text)
	var matches [][]int
	from := 0
	for _, cut := range append(joinedEmailCuts(stripped), len(stripped)) {
		for _, loc := range emailUnicodeRe.FindAllStringIndex(stripped[from:cut], -1) {
			matches = append(matches, []int{from + loc[0], from + loc[1]})
		}
		from = min(cut+1, len(stripped))
	}
	if matches == nil {
		return nil
	}
	out := make([]domainCandidate, 0, len(matches))
	for _, loc := range matches {
		start, end := emailNameStart(stripped, loc[0], loc[1]), loc[1]
		out = append(out, domainCandidate{
			Clean:  stripped[start:end],
			ToOrig: func(cleanOffset int) int { return mapCleanOffset(offsets, start, cleanOffset) },
		})
	}
	return out
}
