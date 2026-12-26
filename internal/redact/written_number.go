package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Phone and Aadhaar numbers are written in many ways: "+91 98450 12345",
// "+91-9845012345". All spellings of one number share a placeholder, which
// is written with the separators the number had: "+91 55512 34567". A
// placeholder is restored the same way, with the separators it has. So a
// value comes back as it was, and the model sees the same digits each time.

// fillDigits writes digits over the last digits of like, keeping what
// stands between them. A "(0)", the trunk zero, counts as a separator.
func fillDigits(like, digits string) string {
	b := []byte(like)
	for i, d := len(b)-1, len(digits)-1; i >= 0 && d >= 0; i-- {
		if b[i] < '0' || b[i] > '9' || b[i] == '0' && i > 0 && b[i-1] == '(' && i+1 < len(b) && b[i+1] == ')' {
			continue
		}
		b[i] = digits[d]
		d--
	}
	return string(b)
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// isNumberType reports whether values of t are written in many ways, and so
// are their placeholders.
func isNumberType(t tokenstore.EntityType) bool {
	switch t.Base() {
	case tokenstore.EntityPhone, tokenstore.EntityIntlPhone, tokenstore.EntityAadhaar, tokenstore.EntityCard, tokenstore.EntityIBAN, tokenstore.EntitySSN, tokenstore.EntityMAC:
		return true
	}
	return false
}

// numberTokenRe matches the placeholders of those types.
var numberTokenRe = regexp.MustCompile(`^(?:GB)?[0-9a-f][0-9a-f:. -]*$`)

// numberAsFirstSeen is asFirstSeen for a number that is a password too, or
// a password that is a number too.
func (e *Engine) numberAsFirstSeen(d Detection, written string) Detection {
	lk := d.Lookups[0]
	if len(d.Lookups) != 1 || isHostType(lk.Type) {
		return d
	}
	if !isNumberType(lk.Type) {
		token, ok := e.store.LookupToken(lk.Real)
		if !ok || d.Format != nil || lk.Real != written || !numberTokenRe.MatchString(token) || strings.ContainsAny(token, "GB:") {
			return d
		}
		d.Format = func(tokens []string) string {
			if cc, _, ok := parseIntlPhone(written); ok && strings.HasPrefix(tokens[0], tokenstore.TokenIntlPhonePrefix) {
				return "+" + cc + "-" + tokens[0]
			}
			return fillDigits(written, stripNonDigits(tokens[0]))
		}
		return d
	}
	for _, key := range []string{lk.was, lk.Real} {
		if token, ok := e.store.LookupToken(key); ok && !numberTokenRe.MatchString(token) {
			// The placeholder stands for the value as it was written there.
			// Another spelling has one of its own.
			return Detection{Start: d.Start, End: d.End, Lookups: []lookup{{Real: written, Type: tokenstore.EntityPassword}}}
		}
	}
	return d
}

// --- US and Canada -------------------------------------------------------

// canonicalUS is how a US number is stored, a form nobody writes.
func canonicalUS(digits string) string { return "+1(" + digits[:3] + ")" + digits[3:] }

// usDigits returns the ten digits of a number stored by canonicalUS.
func usDigits(real string) (string, bool) {
	if len(real) != 14 || real[:3] != "+1(" || real[6] != ')' {
		return "", false
	}
	return real[3:6] + real[7:], true
}

// isUSNumber reports whether ten digits can be a number in use: neither
// the area code nor the exchange starts with 0 or 1 or ends in 11.
func isUSNumber(d string) bool {
	return d[0] >= '2' && d[3] >= '2' && d[1:3] != "11" && d[4:6] != "11"
}

// listNumbers are ports, and sizes in powers of two: "443 445 3389" and
// "256 512 1024" have the shape of a number written with spaces.
var listNumbers = map[string]bool{
	"256": true, "512": true, "1024": true, "2048": true, "4096": true, "8192": true, "389": true, "443": true, "445": true, "464": true, "465": true,
	"514": true, "515": true, "543": true, "544": true, "548": true, "554": true, "587": true, "593": true, "631": true, "636": true, "853": true,
	"873": true, "902": true, "990": true, "993": true, "995": true, "3268": true, "3269": true, "3306": true, "3389": true, "5432": true,
	"5900": true, "5985": true, "5986": true, "6379": true, "8000": true, "8080": true, "8443": true, "9200": true, "1433": true, "1521": true,
}

// dialledFirstRe is what is dialled before a number, or a single digit after
// a word, such as an extension.
var dialledFirstRe = regexp.MustCompile(`(?:^|[^\d \t][ \t]*)(?:(?:\+|00|011[ \t]*)?1|\d)$`)

// isNumberList reports whether the number at text[start:end], written with
// spaces alone, is rather a part of a list of numbers.
func isNumberList(text string, start, end int) bool {
	groups := strings.Fields(text[start:end])
	if len(groups) != 3 || strings.Trim(text[start:end], "0123456789 \t") != "" {
		return false
	}
	known := 0
	for _, g := range groups {
		if listNumbers[g] {
			known++
		}
	}
	if known == 0 {
		return false // a row of telephone numbers
	}
	before := strings.TrimRight(text[:start], " \t")
	if len(before) < start && dialledFirstRe.MatchString(before) {
		return false
	}
	if len(before) > 0 && len(before) < start && isDigitByte(before[len(before)-1]) {
		return true
	}
	if after := strings.TrimLeft(text[end:], " \t"); len(after) > 0 && len(after) < len(text)-end && isDigitByte(after[0]) {
		return true
	}
	return listNumbers[groups[0]] && listNumbers[groups[1]] || listNumbers[groups[1]] && listNumbers[groups[2]]
}

// usPlaceholderRe is a US placeholder in any spelling.
var usPlaceholderRe = regexp.MustCompile(`\(?\d{3}\)?(?:[-. \t]?\r?\n[ \t]*|[-. \t])?555(?:[-. \t]?\r?\n[ \t]*|[-. \t])?01\d{2}`)

var usCodeEndRe = regexp.MustCompile(`(?i)(?:\+|%2B)1\.?$`)

// codeBeforeBracketRe is the code of the country right before a "(".
var codeBeforeBracketRe = regexp.MustCompile(`(?i)(?:\+|%2B|^|[^\d])1$`)

// usCodeBeforeRe is the "+1" in front of a number.
var usCodeBeforeRe = regexp.MustCompile(`(?i)(?:\+|%2B)1[-. \t]*$`)

// detokenizeUSPhones restores US numbers as the placeholder is written.
func (e *Engine) detokenizeUSPhones(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "555") {
		return text
	}
	var b strings.Builder
	last := 0
	for _, m := range usPlaceholderRe.FindAllStringIndex(text, -1) {
		written := text[m[0]:m[1]]
		if m[1] < len(text) && isDigitByte(text[m[1]]) {
			continue
		}
		// Ten digits in a row are a placeholder only after "+1".
		before := text[max(0, m[0]-4):m[0]]
		if len(written) == 10 {
			if !usCodeEndRe.MatchString(before) {
				continue
			}
		} else if m[0] > 0 && isDigitByte(text[m[0]-1]) && !afterEscape(text, m[0]) && (written[0] != '(' || !codeBeforeBracketRe.MatchString(before)) && !usCodeEndRe.MatchString(before) {
			continue
		}
		d := stripNonDigits(written)
		real, ok := e.store.LookupReal(d[:3] + "-" + d[3:6] + "-" + d[6:])
		if !ok {
			continue
		}
		if digits, ok := usDigits(real); ok {
			real = fillDigits(written, digits)
		} else if old := stripNonDigits(real); strings.HasPrefix(real, "+1") && len(old) == 11 && usCodeBeforeRe.MatchString(text[max(0, m[0]-8):m[0]]) {
			// Stored by an older version with the "+1" that is written here
			// already.
			real = fillDigits(written, old[1:])
		} else if written[0] == '(' && !strings.Contains(real, "(") || written[0] != '(' && strings.HasPrefix(written[3:], ")") {
			// Stored by an older version, as it was written: only the
			// digits of the placeholder stand for it.
			real = fillDigits(written, stripNonDigits(real))
		}
		dbg.Replacement("detokenize", "phone", real, written)
		b.WriteString(text[last:m[0]] + real)
		last = m[1]
	}
	if last == 0 {
		return text
	}
	return b.String() + text[last:]
}

// --- other countries ------------------------------------------------------

var (
	writtenDateRe = regexp.MustCompile(`^\+(?:19|20)\d{2}(?:-[01]\d-[0-3]\d|[01]\d[0-3]\d(?:\D|$|[0-2]\d[0-5]\d))`)
	exponentRe    = regexp.MustCompile(`^[eE][+-]?\d`) // of a decimal
	plusIPv4Re    = regexp.MustCompile(`^\+\d{1,3}(?:\.\d{1,3}){2,}`)
)

// intlPlaceholderRe is an international placeholder in any spelling, and
// maybe digits that follow it.
var intlPlaceholderRe = regexp.MustCompile(`\+\d{1,3}(?:[ \t]?\(0\)[ \t]?|[ \t]\(|[ \t().-]?)(?:(?:0[1468]?[45]?|80?|1)(?:\)[ \t]|[ \t().-]?))?5(?:\)[ \t]|[ \t().-]?)5(?:\)[ \t]|[ \t().-]?)5(?:(?:\)[ \t]|[ \t().-]?)\d){4,9}`)

// detokenizeIntlPhones restores the numbers whose placeholder has as many
// digits as they have. Shorter and older ones: detokenizeIntlPhoneTokens.
func (e *Engine) detokenizeIntlPhones(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "+") || !strings.Contains(text, "5") {
		return text
	}
	restore := func(m string) string {
		for end := len(m); end > 0; {
			cc, national, ok := splitCallingCode(stripNonDigits(strings.Replace(m[:end], "(0)", "", 1)))
			if i := strings.Index(national, "555"); i > 0 {
				national = national[i:] // the trunk zero before it
			}
			if !ok || len(national) < 7 {
				break
			}
			if real, ok := e.store.LookupReal(national); ok && strings.HasPrefix(real, "+"+cc) && len(real) == 1+len(cc)+len(national) {
				real = fillDigits(m[:end], real[1+len(cc):])
				dbg.Replacement("detokenize", "intl_phone", real, m[:end])
				return real + m[end:]
			}
			// Without the last group: it may be other digits.
			end = len(strings.TrimRight(m[:max(0, strings.LastIndexAny(m[:end], " \t\r\n().-"))], " \t\r\n().-"))
		}
		return m
	}
	text = intlPlaceholderRe.ReplaceAllStringFunc(text, restore)
	if strings.Contains(text, "\n") {
		text = intlWrappedPlaceholderRe.ReplaceAllStringFunc(text, restore)
	}
	return text
}

// intlWrappedPlaceholderRe is one with a line break in it.
var intlWrappedPlaceholderRe = regexp.MustCompile(`\+\d(?:[ \t().-]{0,2}\d){0,14}[ \t().-]{0,2}\r?\n[ \t]*\(?\d(?:[ \t().-]{0,2}\d){0,14}`)

// --- Aadhaar --------------------------------------------------------------

// aadhaarCueRe is a word that says what a number is.
var aadhaarCueRe = regexp.MustCompile(`(?i)aadha|uidai|\buid\b|आधार`)

// isSpacedAadhaar reports whether val is an Aadhaar number in three groups.
func isSpacedAadhaar(val string) bool {
	if len(val) < 14 || isDigitByte(val[4]) {
		return false
	}
	dets, err := (aadhaarDetector{}).Detect(val)
	return err == nil && len(dets) == 1 && dets[0].Start == 0 && dets[0].End == len(val)
}

// aadhaarPlaceholderRe is an Aadhaar placeholder in any spelling.
var aadhaarPlaceholderRe = regexp.MustCompile(strings.TrimSpace(tokenstore.TokenAadhaarPrefix) + `[ \x{00A0}-]?\d{4}[ \x{00A0}-]?\d{4}`)

// spacedAadhaar is an Aadhaar number, or its placeholder, as it is stored.
func spacedAadhaar(digits string) string {
	return digits[:4] + " " + digits[4:8] + " " + digits[8:]
}

func (e *Engine) detokenizeAadhaar(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "0000") {
		return text
	}
	core := boundaryCore{re: aadhaarPlaceholderRe, boundary: true, end: true}
	return replaceSpans(text, coreMatches(core, text), func(m string) string {
		real, ok := e.store.LookupReal(spacedAadhaar(stripNonDigits(m)))
		if !ok {
			return m
		}
		if d := stripNonDigits(real); len(d) == 12 {
			real = fillDigits(m, d)
		}
		dbg.Replacement("detokenize", "aadhaar", real, m)
		return real
	})
}

// StoredForms returns the forms under which value may be in the store:
// itself, and the common form of a number written in another way.
func StoredForms(value string) []string {
	out := []string{value, strings.ToLower(value)}
	d := stripNonDigits(strings.Replace(value, "(0)", "", 1))
	switch {
	case strings.HasPrefix(value, "+"):
		out = append(out, "+"+d)
		if len(d) == 11 && d[0] == '1' {
			out = append(out, canonicalUS(d[1:]))
		}
	case len(d) == 10 && len(value) > 10:
		out = append(out, canonicalUS(d))
	case len(d) == 12:
		out = append(out, spacedAadhaar(d))
	}
	if mac, ok := canonicalMAC(value); ok && len(d) > 0 {
		out = append(out, mac)
	}
	return out
}
