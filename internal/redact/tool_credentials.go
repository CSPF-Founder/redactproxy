package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// This file finds passwords that carry no "password" label but stand
// where a known tool or file format puts one. Each rule is tied to that
// tool's name or fixed marker: a password has no shape of its own, so the
// position is the only signal.

// unlabelledPasswords are the rules passwordDetector runs after its own.
// Each returns the [start, end) spans of the passwords in text.
var unlabelledPasswords = []func(text string) [][2]int{
	loginLinePasswords,
}

// isLiteralPassword reports whether val, found by position, is a password
// and not a stand-in for one. Unlike passwordValueSpan it accepts plain
// letters: "-p Winter" on a command line is a value, never a variable.
func isLiteralPassword(val string) bool {
	n := utf8.RuneCountInString(val)
	if n < 4 || n > 200 || strings.HasPrefix(val, tokenstore.TokenPasswordPrefix) ||
		strings.HasPrefix(val, tokenstore.TokenPasswordHashPrefix) {
		return false
	}
	switch strings.ToLower(val) {
	case "pass", "test", "password1", "yourpassword", "your_password":
		return false
	}
	return !passwordNonValues[strings.ToLower(val)] && !isPasswordPlaceholder(val) &&
		(val[0] != '{' || val[len(val)-1] != '}') && !strings.HasPrefix(val, "#{")
}

// writtenEscapeRe is a line break, tab, quote or color code written as an
// escape. In JSON or a log line it ends a value just as the character
// itself would.
var writtenEscapeRe = regexp.MustCompile(`\\{1,4}(?:[nrt"]|u001[bB]|x1[bB]|033)`)

// unescapedEnd returns end, or the offset of the first written escape
// between start and end.
func unescapedEnd(text string, start, end int) int {
	if loc := writtenEscapeRe.FindStringIndex(text[start:end]); loc != nil {
		return start + loc[0]
	}
	return end
}

// --- netexec login line ---

// loginLineRe is the result line of netexec and crackmapexec,
// "[+] ACME\alice:Summer2024! (Pwn3d!)", up to the password. "[-]" is a
// failed try, which often holds a password that works elsewhere.
var loginLineRe = regexp.MustCompile(`\[[+-]\][ \t]+[\w.-]{1,64}\\{1,4}[^\s:\\]{1,64}:([^\s\x1b]+)`)

var ntHashOnlyRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}$`)

func loginLinePasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "[+]") && !strings.Contains(text, "[-]") {
		return nil
	}
	for _, m := range loginLineRe.FindAllStringSubmatchIndex(text, -1) {
		end := unescapedEnd(text, m[2], m[3])
		if v := text[m[2]:end]; isLiteralPassword(v) && !ntHashOnlyRe.MatchString(v) { // hashDetector has the hashes
			out = append(out, [2]int{m[2], end})
		}
	}
	return out
}
