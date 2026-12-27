package redact

import (
	"regexp"
	"slices"
	"strings"
)

// Most patterns can match within one line only, and only on one with a
// certain word in it. Finding that word is far faster than running a
// pattern, so these read just the lines that have it. The matches are those
// a run over the whole text finds.

// linesWith returns the [start, end) of the lines of hay that hold one of
// needles, in order.
func linesWith(hay string, needles ...string) (out [][2]int) {
	for _, n := range needles {
		for pos := 0; ; {
			i := strings.Index(hay[pos:], n)
			if i < 0 {
				break
			}
			i += pos
			start, end := lineAt(hay, i)
			out = append(out, [2]int{start, end})
			if pos = end; pos >= len(hay) {
				break
			}
		}
	}
	return sortedLines(out, len(needles))
}

// sortedLines puts lines found for several needles in order, each once.
func sortedLines(lines [][2]int, needles int) [][2]int {
	if needles > 1 {
		slices.SortFunc(lines, func(a, b [2]int) int { return a[0] - b[0] })
		lines = slices.Compact(lines)
	}
	return lines
}

// lineAt returns the line of text that i is in, without its "\n".
func lineAt(text string, i int) (start, end int) {
	start = strings.LastIndexByte(text[:i], '\n') + 1
	if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
		return start, i + n
	}
	return start, len(text)
}

// hexLines returns the lines of text with n hex digits in a row.
func hexLines(text string, n int) (out [][2]int) {
	for i := n - 1; i < len(text); {
		if !isHexDigit(text[i]) {
			i += n
			continue
		}
		from := i
		for from > 0 && i-from < n && isHexDigit(text[from-1]) {
			from--
		}
		to := i + 1
		for to < len(text) && to-from < n && isHexDigit(text[to]) {
			to++
		}
		if to-from < n {
			i = to + n
			continue
		}
		start, end := lineAt(text, i)
		out = append(out, [2]int{start, end})
		i = end + n
	}
	return out
}

// colonLines returns the lines of text with n colons or more.
func colonLines(text string, n int) (out [][2]int) {
	for _, l := range linesWith(text, ":") {
		if strings.Count(text[l[0]:l[1]], ":") >= n {
			out = append(out, l)
		}
	}
	return out
}

// matchLines returns the matches of re in lines, as
// FindAllStringSubmatchIndex does for the whole text.
func matchLines(re *regexp.Regexp, text string, lines [][2]int) (out [][]int) {
	for _, l := range lines {
		for _, m := range re.FindAllStringSubmatchIndex(text[l[0]:l[1]], -1) {
			for i := range m {
				if m[i] >= 0 {
					m[i] += l[0]
				}
			}
			out = append(out, m)
		}
	}
	return out
}

// lowerASCII is text with small letters for A to Z, and every other byte as
// it is, so that offsets in it are offsets in text.
func lowerASCII(text string) string {
	i := strings.IndexFunc(text, func(r rune) bool { return r >= 'A' && r <= 'Z' })
	if i < 0 {
		return text
	}
	b := []byte(text)
	for ; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
