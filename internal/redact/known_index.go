package redact

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// valueIndex finds known values in a text, in a time that grows with the
// text and hardly with their number: thousands of logins are known after one
// dump of them. The values are sorted, so those that start with the same
// letters stand together, and at each place in the text every further
// letter narrows them down to fewer, mostly to none at the first or second.
type valueIndex struct {
	values []string
	added  []uint64    // when each became known; see knownAddedSinceIn
	first  [257]uint32 // where the values that start with each byte begin
}

func newValueIndex(values []string, added map[string]uint64) *valueIndex {
	x := &valueIndex{values: values}
	slices.Sort(x.values)
	x.added = make([]uint64, len(values))
	for i, v := range x.values {
		x.added[i] = added[v]
		x.first[int(v[0])+1]++
	}
	for c := range 256 {
		x.first[c+1] += x.first[c]
	}
	return x
}

// at calls found with the index of each value that text has at i, the
// shortest first, until it returns false.
func (x *valueIndex) at(text string, i int, found func(n int) bool) {
	lo, hi := int(x.first[text[i]]), int(x.first[int(text[i])+1])
	for depth := 1; lo < hi; depth++ {
		for lo < hi && len(x.values[lo]) == depth { // the shortest of them is the first
			if !found(lo) {
				return
			}
			lo++
		}
		if lo == hi || i+depth >= len(text) {
			return
		}
		c := text[i+depth]
		if a, b := x.values[lo][depth], x.values[hi-1][depth]; a == c && b == c {
			continue
		} else if c < a || c > b {
			return
		}
		lo += below(x.values[lo:hi], depth, c)
		hi = lo + below(x.values[lo:hi], depth, c+1)
	}
}

// below returns how many of values, sorted and alike up to depth, have a byte
// under c there.
func below(values []string, depth int, c byte) int {
	lo, hi := 0, len(values)
	for lo < hi {
		if mid := (lo + hi) / 2; values[mid][depth] < c {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// longest returns the length of the longest value that text has at i.
func (x *valueIndex) longest(text string, i int) (n int) {
	x.at(text, i, func(v int) bool { n = len(x.values[v]); return true })
	return n
}

// hasNewer reports whether text has a value added after since.
func (x *valueIndex) hasNewer(text string, since uint64) (found bool) {
	for i := 0; i < len(text) && !found; i++ {
		x.at(text, i, func(v int) bool { found = x.added[v] > since; return !found })
	}
	return found
}

// foldedText is a text in one letter case, as (?i) in a pattern compares.
type foldedText struct {
	text string
	from []int // where each byte's letter is in the text itself; nil if at the same place
}

// foldCase returns text with each letter as the first of those that are the
// same letter in another case.
func foldCase(text string) foldedText {
	plain := true
	for i := range len(text) {
		if text[i] >= utf8.RuneSelf {
			plain = false
			break
		}
	}
	if plain {
		return foldedText{text: strings.ToLower(text)}
	}
	var b strings.Builder
	b.Grow(len(text))
	from := make([]int, 0, len(text)+1)
	for i, r := range text {
		b.WriteRune(foldRune(r))
		for len(from) < b.Len() {
			from = append(from, i)
		}
	}
	return foldedText{b.String(), append(from, len(text))}
}

func foldRune(r rune) rune {
	if r < utf8.RuneSelf && r != 'k' && r != 'K' && r != 's' && r != 'S' {
		return unicode.ToLower(r)
	}
	least := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		least = min(least, next)
	}
	if least < utf8.RuneSelf {
		return unicode.ToLower(least)
	}
	return least
}

// origin returns where byte i of the folded text is in the text itself.
func (f foldedText) origin(i int) int {
	if f.from == nil {
		return i
	}
	return f.from[i]
}
