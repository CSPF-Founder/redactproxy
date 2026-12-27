package redact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// This file finds what Django keeps for a session: its data, signed, and its
// key, which is all a browser sends to be logged in.

var (
	// djangoSignedRe is JSON in base64, packed or not, the time in base 62
	// and the signature.
	djangoSignedRe = regexp.MustCompile(`(?:\.eJ[\w-]{8,}|eyJ[\w-]+|e30)(?::|%3[Aa])[0-9A-Za-z]{6}(?::|%3[Aa])[\w-]{27,43}`)
	// djangoOldRe is the form before Django 3.1, "<40 hex digits>:{...}".
	djangoOldRe     = regexp.MustCompile(`^[0-9a-f]{40}:\{`)
	djangoKeyLeftRe = regexp.MustCompile(`(?:^|[^\w-])([a-z0-9]{32})['"]?[ \t]*[,|\t][ \t]*['"]?$`)
)

func djangoSessions(text string) (out [][2]int) {
	value := func(start, end int) {
		out = append(out, [2]int{start, end})
		from := max(0, start-60)
		if m := djangoKeyLeftRe.FindStringSubmatchIndex(text[from:start]); m != nil && (from == 0 || m[2] > 0) {
			out = append(out, [2]int{from + m[2], from + m[3]})
		}
	}
	if containsAny(text, "eyJ", ".eJ", "e30") {
		for _, m := range djangoSignedRe.FindAllStringIndex(text, -1) {
			sign := m[1] - 1
			for sign >= 0 && text[sign] != ':' && text[sign-2:sign+1] != "%3A" && text[sign-2:sign+1] != "%3a" {
				sign--
			}
			if n := m[1] - sign - 1; (n == 27 || n == 43) && !inName(text, m[0]-1) && !inName(text, m[1]) {
				value(m[0], m[1])
			}
		}
	}
	// ":{" and a quote behind forty digits are "p7I" in base64.
	for from := 0; ; {
		i := strings.Index(text[from:], "p7I")
		if i < 0 {
			break
		}
		start, end := from+i-54, from+i
		from = end + 3
		if start < 0 || start > 0 && isBase64Byte(text[start-1]) && (text[start-1] != '+' || start > 1 && text[start-2] != '\n') { // but for the "+" of a diff
			continue
		}
		if head, err := base64.StdEncoding.DecodeString(text[start : start+56]); err != nil || !djangoOldRe.Match(head) {
			continue
		}
		for end < len(text) && (isBase64Byte(text[end]) || text[end] == '=') {
			end++
		}
		value(start, end)
	}
	return out
}

func inName(text string, i int) bool {
	return i >= 0 && i < len(text) && (isAlnumByte(text[i]) || text[i] == '_' || text[i] == '-')
}

func isBase64Byte(c byte) bool { return isAlnumByte(c) || c == '+' || c == '/' }
