package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// This file finds payment cards, bank accounts and US social security
// numbers, and UK phone numbers without their country code. As with phone
// numbers, one number has one placeholder, written the way the number is
// (see written_number.go).

// --- payment cards ----------------------------------------------------------

// cardRe is a number of 14 to 16 digits in a row, or grouped as on a card,
// where a "+" is a space in a URL.
var cardRe = regexp.MustCompile(`\d{4}(?:[ +-]\d{4}){3}|\d{4}[ +-]\d{6}[ +-]\d{4,5}|\d{14,16}`)

// testCards are the numbers payment providers give out for testing.
var testCards = map[string]bool{
	"4111111111111111": true, "4242424242424242": true, "4012888888881881": true, "4000056655665556": true, "4000000000000002": true, "4000000000009995": true, "4000002500003155": true, "4000000000003220": true,
	"5555555555554444": true, "5105105105105100": true, "5200828282828210": true, "2223003122003222": true, "378282246310005": true, "371449635398431": true, "378734493671000": true,
	"6011111111111117": true, "6011000990139424": true, "3056930009020004": true, "38520000023237": true, "3530111333300000": true,
}

func luhnValid(digits string) bool {
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// isCardNumber checks the issuer's prefix, its length and the check digit.
func isCardNumber(d string) bool {
	num := func(n int) int {
		v := 0
		for i := range n {
			v = v*10 + int(d[i]-'0')
		}
		return v
	}
	p2, p3, p4 := num(2), num(3), num(4)
	ok := false
	switch len(d) {
	case 16:
		ok = d[0] == '4' || p2 >= 51 && p2 <= 55 || p4 >= 2221 && p4 <= 2720 || p4 == 6011 || p2 == 65 || p3 >= 644 && p3 <= 649 ||
			p4 >= 3528 && p4 <= 3589 || p2 == 60 || p2 == 81 || p2 == 82 || p3 == 508
	case 15:
		ok = p2 == 34 || p2 == 37
	case 14:
		ok = p2 == 36 || p2 == 38 || p3 >= 300 && p3 <= 305
	}
	if !ok || testCards[d] || !luhnValid(d) {
		return false
	}
	for i := 1; i < len(d)-1; i++ {
		if d[i] != d[1] {
			return !isDegenerateDigitRun(d)
		}
	}
	return false // "4000000000000002"
}

// oneSeparator reports whether the groups of val are all written with the
// same separator.
func oneSeparator(val string) bool {
	kinds := 0
	for _, sep := range []string{" ", "+", "-"} {
		if strings.Contains(val, sep) {
			kinds++
		}
	}
	return kinds < 2
}

// standsAlone reports whether text[start:end] is no part of a longer
// number, word, path or decimal.
func standsAlone(text string, start, end int) bool {
	if start > 0 {
		if c := text[start-1]; isAlnumByte(c) || (strings.IndexByte("._-/", c) >= 0 || c == '+' && !strings.Contains(text[start:end], "+")) {
			return false
		}
		if start > 1 && text[start-1] == ' ' && isDigitByte(text[start-2]) && strings.Contains(text[start:end], " ") {
			return false
		}
	}
	if end < len(text) {
		c := text[end]
		if isAlnumByte(c) || strings.IndexByte("_-/", c) >= 0 {
			return false
		}
		if (c == '.' || c == ' ' && strings.Contains(text[start:end], " ")) && end+1 < len(text) && isDigitByte(text[end+1]) {
			return false
		}
	}
	return true
}

type cardDetector struct{}

func (cardDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range cardRe.FindAllStringIndex(text, -1) {
		val := text[m[0]:m[1]]
		if !oneSeparator(val) || !standsAlone(text, m[0], m[1]) {
			continue
		}
		digits := stripNonDigits(val)
		if !isCardNumber(digits) {
			continue
		}
		if len(val) == 16 && digits[0] == '2' && !cardCueRe.MatchString(text[max(0, m[0]-100):m[0]]) {
			continue // 2^51 and its neighbors have a Mastercard's shape
		}
		out = append(out, Detection{
			Start: m[0], End: m[1],
			Lookups: []lookup{{Real: digits, Type: tokenstore.CardType(len(digits))}},
			Format:  func(tokens []string) string { return fillDigits(val, stripNonDigits(tokens[0])) },
		})
	}
	return out, nil
}

var cardCueRe = regexp.MustCompile(`(?i)card|visa|payment|\bpan\b|\bcc`)

var cardPlaceholderRe = regexp.MustCompile(`0000(?:[ +-]?\d){10,12}`)

func (e *Engine) detokenizeCards(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "0000") {
		return text
	}
	return cardPlaceholderRe.ReplaceAllStringFunc(text, func(m string) string {
		// Fewer digits first would find nothing: a token has a set length.
		for end := len(m); end > 0; end-- {
			d := stripNonDigits(m[:end])
			if len(d) < 14 {
				break
			}
			if real, ok := e.store.LookupReal(d[:4] + "-" + d[4:]); ok {
				real = fillDigits(m[:end], real)
				dbg.Replacement("detokenize", "card", real, m[:end])
				return real + m[end:]
			}
		}
		return m
	})
}

// --- IBAN -------------------------------------------------------------------

// ibanLengths are the countries that use IBANs.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
	"DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
	"ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31,
	"SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

var ibanRe = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}\b|(?:[ +][A-Z0-9]{4}){2,7}(?:[ +][A-Z0-9]{1,3}\b)?)`)

func ibanValid(s string) bool {
	rem := 0
	for i := range len(s) {
		c := s[(i+4)%len(s)]
		if isDigitByte(c) {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			rem = (rem*100 + int(c-'A') + 10) % 97
		}
	}
	return rem == 1
}

// noSpaces takes out the spaces, which are "+" in a URL.
var noSpaces = strings.NewReplacer(" ", "", "+", "")

// writtenPrefix returns the end of the first n characters of s that are
// not spaces, or -1.
func writtenPrefix(s string, n int) int {
	for i := range len(s) {
		if s[i] != ' ' && s[i] != '+' {
			if n--; n == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// writeLike writes compact with the spaces of like.
func writeLike(like, compact string) string {
	b := []byte(like)
	n := 0
	for i := range b {
		if b[i] != ' ' && b[i] != '+' && n < len(compact) {
			b[i] = compact[n]
			n++
		}
	}
	return string(b)
}

type ibanDetector struct{}

func (ibanDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range ibanRe.FindAllStringIndex(text, -1) {
		n := ibanLengths[text[m[0]:m[0]+2]]
		if n == 0 {
			continue
		}
		end := writtenPrefix(text[m[0]:m[1]], n)
		if end < 0 || m[0]+end < len(text) && isAlnumByte(text[m[0]+end]) {
			continue
		}
		val := text[m[0] : m[0]+end]
		compact := noSpaces.Replace(val)
		if !ibanValid(compact) {
			continue
		}
		out = append(out, Detection{
			Start: m[0], End: m[0] + end,
			Lookups: []lookup{{Real: compact, Type: tokenstore.IBANType(compact[:2], n)}},
			Format: func(tokens []string) string {
				if len(tokens[0]) != n {
					return tokens[0] // known as something else, a block rule's say
				}
				return writeLike(val, tokens[0])
			},
		})
	}
	return out, nil
}

var ibanPlaceholderRe = regexp.MustCompile(`[A-Z]{2}00(?:[ +]?\d){11,30}`)

func (e *Engine) detokenizeIBANs(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "00") {
		return text
	}
	return ibanPlaceholderRe.ReplaceAllStringFunc(text, func(m string) string {
		end := writtenPrefix(m, ibanLengths[m[:2]])
		if end < 0 {
			return m
		}
		real, ok := e.store.LookupReal(noSpaces.Replace(m[:end]))
		if !ok {
			return m
		}
		real = writeLike(m[:end], real)
		dbg.Replacement("detokenize", "iban", real, m[:end])
		return real + m[end:]
	})
}

// --- US social security numbers -----------------------------------------------

// ssnRe is a number next to its label. On its own the shape is too common.
var ssnRe = regexp.MustCompile(`(?i)\b(?:ssn|social[ -]security(?:[ -](?:number|no\.?|num))?)["']?[ \t]*(?:is|[:=#])?[ \t]*["']?(\d{3}-\d{2}-\d{4}|\d{3} \d{2} \d{4}|\d{9})(?:[^\dA-Za-z-]|$)`)

type ssnDetector struct{}

func (ssnDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range ssnRe.FindAllStringSubmatchIndex(text, -1) {
		val := text[m[2]:m[3]]
		d := stripNonDigits(val)
		if d[:3] == "000" || d[:3] == "666" || d[0] == '9' || d[3:5] == "00" || d[5:] == "0000" || isDegenerateDigitRun(d) {
			continue
		}
		out = append(out, Detection{
			Start: m[2], End: m[3],
			Lookups: []lookup{{Real: d[:3] + "-" + d[3:5] + "-" + d[5:], Type: tokenstore.EntitySSN}},
			Format:  func(tokens []string) string { return fillDigits(val, stripNonDigits(tokens[0])) },
		})
	}
	return out, nil
}

var ssnPlaceholderCore = boundaryCore{re: regexp.MustCompile(`000[ -]?\d{2}[ -]?\d{4}`), boundary: true, end: true}

func (e *Engine) detokenizeSSNs(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "000") {
		return text
	}
	return replaceSpans(text, coreMatches(ssnPlaceholderCore, text), func(m string) string {
		d := stripNonDigits(m)
		real, ok := e.store.LookupReal(d[:3] + "-" + d[3:5] + "-" + d[5:])
		if !ok {
			return m
		}
		real = fillDigits(m, stripNonDigits(real))
		dbg.Replacement("detokenize", "ssn", real, m)
		return real
	})
}

// --- UK phone numbers without +44 ---------------------------------------------

// ukPhoneRe is a number next to a word that says it is one.
var ukPhoneRe = regexp.MustCompile(`(?i)\b(?:tel|telephone|phone|mobile|mob|cell|fax|call|ring|landline|whatsapp|sms)(?:[ \t]+(?:no\.?|number))?["']?\.?[ \t]*[:=]?[ \t]*["']?(\(?0[1-378]\d{1,4}\)?[ -]?\d{3,6}(?:[ -]?\d{3,4})?)(?:[^\dA-Za-z-]|$)`)

// ukPhoneStartRe is how such a number begins, to look for it only where one
// can be.
var ukPhoneStartRe = regexp.MustCompile(`0[1-378]\d{1,4}\)?[ -]?\d{3}`)

func ukPhones(text string) (out []Detection) {
	if !ukPhoneStartRe.MatchString(text) {
		return nil
	}
	for _, m := range ukPhoneRe.FindAllStringSubmatchIndex(text, -1) {
		val := text[m[2]:m[3]]
		d := stripNonDigits(val)
		if len(d) != 11 || isDegenerateDigitRun(d[1:]) {
			continue
		}
		out = append(out, Detection{
			Start: m[2], End: m[3],
			Lookups: []lookup{{Real: "+44" + d[1:], Type: tokenstore.IntlPhoneType(10)}},
			Format:  func(tokens []string) string { return fillDigits(val, tokens[0]) },
		})
	}
	return out
}

// ukPlaceholderRe is "0" and a placeholder of ten digits, "555" first.
var ukPlaceholderRe = regexp.MustCompile(`\(?0(?:\)?[ -]?5){3}(?:\)?[ -]?\d){7}`)

func (e *Engine) detokenizeUKPhones(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "05") {
		return text
	}
	return replaceSpans(text, coreMatches(boundaryCore{re: ukPlaceholderRe, boundary: true, end: true}, text), func(m string) string {
		real, ok := e.store.LookupReal(stripNonDigits(m)[1:])
		if !ok || !strings.HasPrefix(real, "+44") || len(real) != 13 {
			return m
		}
		real = fillDigits(m, real[3:])
		dbg.Replacement("detokenize", "intl_phone", real, m)
		return real
	})
}
