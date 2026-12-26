package redact

import (
	"regexp"
	"strings"
)

// joinRe joins a string to the next one.
var joinRe = regexp.MustCompile(`^[ \t]*[,+.][ \t]*$`)

// joinedString returns where the password starts if the one at pos, right
// behind its label, is in a string of its own, and pos if not. The quote may
// close the string the label is in, and the password be in the next one:
// 'password=' + 'x'.
func joinedString(text string, pos int) int {
	if pos >= len(text) || strings.IndexByte(`'"`+"`", text[pos]) < 0 || openQuote(text, pos) != text[pos] {
		return pos
	}
	i := strings.IndexAny(text[pos+1:], `'"`+"`\n")
	if i < 0 || text[pos+1+i] == '\n' || !joinRe.MatchString(text[pos+1:pos+1+i]) {
		return pos
	}
	return pos + 1 + i
}

// openQuote returns the quote of the string that text[pos] is in, reading
// its line as code, or 0. The apostrophe of "don't" opens none.
func openQuote(text string, pos int) (open byte) {
	start := strings.LastIndexByte(text[:pos], '\n') + 1
	if pos-start > 4000 {
		return 0
	}
	for i := start; i < pos; i++ {
		c := text[i]
		switch {
		case c == '\\':
			i++
		case c != '\'' && c != '"' && c != '`':
		case open == c:
			open = 0
		case open == 0 && (i == start || !isAlnumByte(text[i-1])):
			open = c
		}
	}
	return open
}
