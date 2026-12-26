package redact

import (
	"regexp"
	"strings"
)

// joinRe joins a string to the next one.
var joinRe = regexp.MustCompile(`^[ \t]*[,+.][ \t]*$`)

var (
	// looseJoinRe joins two strings in Visual Basic, or with nothing between
	// them, as in C and Python. Lists look the same.
	looseJoinRe = regexp.MustCompile(`^[ \t]*&?[ \t]+$`)
	// inBracesRe is a string alone in the braces of an f-string.
	inBracesRe = regexp.MustCompile(`^\{(?:'([^'"\n]{4,200})'|"([^'"\n]{4,200})")\}`)
	// settingRe is a part of a query or another label.
	settingRe = regexp.MustCompile(`^&|[=:]$|^[\w.-]+=[^&]*&`)
)

// isJoinedPassword is for the places where another string may stand as well.
func isJoinedPassword(val string) bool {
	return !settingRe.MatchString(val) && isLikelyQuoted(val)
}

// joinedString returns where the password starts if the one at pos, right
// behind its label, is in a string of its own, and pos if not. The quote may
// close the string the label is in, and the password be in the next one:
// 'password=' + 'x'.
func joinedString(text string, pos int) int {
	if pos < len(text) && text[pos] == '{' {
		if m := inBracesRe.FindStringSubmatchIndex(text[pos:min(len(text), pos+210)]); m != nil {
			if start, end := pos+max(m[2], m[4]), pos+max(m[3], m[5]); isJoinedPassword(text[start:end]) {
				return start - 1
			}
		}
		return pos
	}
	if pos >= len(text) || strings.IndexByte(`'"`+"`", text[pos]) < 0 || openQuote(text, pos) != text[pos] {
		return pos
	}
	i := strings.IndexAny(text[pos+1:], `'"`+"`\n")
	if i < 0 || text[pos+1+i] == '\n' {
		return pos
	}
	next := pos + 1 + i
	if between := text[pos+1 : next]; !joinRe.MatchString(between) {
		end := strings.IndexByte(text[next+1:], text[next])
		if !looseJoinRe.MatchString(between) || end < 0 || !isJoinedPassword(text[next+1:next+1+end]) {
			return pos
		}
	}
	return next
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
