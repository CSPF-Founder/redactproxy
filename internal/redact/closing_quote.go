package redact

import (
	"regexp"
	"slices"
	"strings"
)

// joinRe joins a string to the next one.
var joinRe = regexp.MustCompile(`^[ \t]*[+.][ \t]*$`)

var (
	// argumentRe is what stands between two arguments, or joins two strings in
	// Visual Basic. The second one is often a file or a message.
	argumentRe = regexp.MustCompile(`^[ \t]*[,&][ \t]*$`)
	// placeRe is a file, a path or a pattern of files.
	placeRe = regexp.MustCompile(`^(?:\*.*|(?:[A-Za-z]:|\.{1,2}|~)?[\\/][\w .\\/*-]*|(?:[a-z0-9_.*-]+[\\/])+[a-z0-9_.*-]*|.*\.(?:log|txt|conf|bak|old|out)(?:\.\d+)?)$`)
	// inBracesRe is a string alone in the braces of an f-string.
	inBracesRe = regexp.MustCompile(`^\{(?:'([^'"\n]{4,200})'|"([^'"\n]{4,200})")\}`)
	// settingRe is a part of a query or another label.
	settingRe = regexp.MustCompile(`^[&?;]?[a-z_]+=(?:[^&]*&|$)|^[&?;][A-Za-z_]+=|^[a-z_ ]+:$`)
)

// isOtherArgument reports whether val, in a string of its own behind a label,
// is clearly something else than a password: a file to search in, another
// label, a message.
func isOtherArgument(val string) bool {
	if settingRe.MatchString(val) || placeRe.MatchString(val) || fileEndRe.MatchString(val) && !strongRe.MatchString(val) {
		return true
	}
	words := strings.Fields(strings.ToLower(val))
	return len(words) > 1 && !strongRe.MatchString(val) && slices.ContainsFunc(words, func(w string) bool { return messageWords[w] })
}

// messageWords stand in messages about a password, and in no password of
// several words.
var messageWords = wordSet(`must be is are was not the to of for your please enter it at least characters required invalid incorrect wrong missing empty too and or with from should cannot changed expired updated set`)

// joinedString returns where the password starts if the one at pos, right
// behind its label, is in a string of its own, and pos if not. The quote may
// close the string the label is in, and the password be in the next one:
// 'password=' + 'x'.
func joinedString(text string, pos int) int {
	if pos < len(text) && text[pos] == '{' {
		if m := inBracesRe.FindStringSubmatchIndex(text[pos:min(len(text), pos+210)]); m != nil {
			if start, end := pos+max(m[2], m[4]), pos+max(m[3], m[5]); !isOtherArgument(text[start:end]) && isLikelyQuoted(text[start:end]) {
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
	between, end := text[pos+1:next], strings.IndexByte(text[next+1:], text[next])
	if end < 0 {
		return pos
	}
	switch val := text[next+1 : next+1+end]; {
	case joinRe.MatchString(between):
		if settingRe.MatchString(val) {
			return pos
		}
	case !argumentRe.MatchString(between), isOtherArgument(val), strings.Contains(between, "&") && !isLikelyQuoted(val):
		return pos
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
