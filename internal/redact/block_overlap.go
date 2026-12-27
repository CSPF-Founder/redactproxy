package redact

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// resolveBlocked is resolveOverlaps that leaves nothing of a block entry's
// match, nor of one that it cuts. A match that covers all of the entry's wins
// as usual. Where the two overlap in part, as an address does in
// "10.4.4.9 Harlow Street" with the entry "9 Harlow Street", the rest of one
// would be sent: they are replaced together, by one placeholder. The other
// value is stored as well, so that it is known where it stands alone.
func (e *Engine) resolveBlocked(dets []Detection, text string) []Detection {
	if !slices.ContainsFunc(dets, isBlocked) {
		return resolveOverlaps(dets)
	}
	dets = dropEscapeLetters(dets, text)
	lost := slices.Clone(dets)
	won := resolveOverlaps(dets) // in order, and none overlaps another
	var cut, blocked []Detection // blocked: the entries that count
	for _, d := range lost {
		if !isBlocked(d) {
			continue
		}
		if w := overlapping(won, d.Start, d.End); len(w) != 1 || w[0].Start > d.Start || w[0].End < d.End {
			cut = append(cut, d)
			blocked = append(blocked, d)
		}
	}
	for _, d := range won {
		if isBlocked(d) {
			blocked = append(blocked, d)
		}
	}
	if len(blocked) == 0 {
		return won
	}
	slices.SortFunc(blocked, func(a, b Detection) int { return cmp.Compare(a.Start, b.Start) })
	reach := make([]int, len(blocked)) // the furthest end up to each
	for i, b := range blocked {
		reach[i] = b.End
		if i > 0 {
			reach[i] = max(reach[i], reach[i-1])
		}
	}
	// reachOf is how far the entries go that start before at.
	reachOf := func(at int) int {
		i, _ := slices.BinarySearchFunc(blocked, at, func(b Detection, at int) int { return cmp.Compare(b.Start, at) })
		if i == 0 {
			return 0
		}
		return reach[i-1]
	}
	for _, d := range lost {
		if !isBlocked(d) && reachOf(d.End) > d.Start && leavesText(won, d.Start, d.End, text) {
			if slices.ContainsFunc(overlapping(won, d.Start, d.End), func(w Detection) bool { return !isBlocked(w) }) {
				d.Lookups = nil // it lost to another as well, and is no value then
			}
			cut = append(cut, d)
		}
	}
	for _, f := range laterFinds(text) {
		// An entry inside it is left to its pass.
		if (reachOf(f.start) > f.start || reachOf(f.end) > f.end) && leavesText(won, f.start, f.end, text) && e.isLaterFind(f, text) {
			cut = append(cut, Detection{Start: f.start, End: f.end})
		}
	}
	if len(cut) == 0 {
		return won
	}
	all := append(won, cut...)
	slices.SortStableFunc(all, func(a, b Detection) int { return cmp.Compare(a.Start, b.Start) })
	out := make([]Detection, 0, len(all))
	for i := 0; i < len(all); {
		end, next := all[i].End, i+1
		for ; next < len(all) && all[next].Start < end; next++ {
			end = max(end, all[next].End)
		}
		out = append(out, asOne(all[i:next], end, text))
		i = next
	}
	return out
}

// laterFind is a name for one of the later passes, which would not know it
// with a part replaced; plain is how it is usually written.
type laterFind struct {
	start, end int
	plain      string
}

func laterFinds(text string) (out []laterFind) {
	for _, m := range dotFormRuns(text) {
		plain, _ := splitDots(text[m[0]:m[1]])
		out = append(out, laterFind{m[0], m[1], plain})
	}
	if hasLDAPName(text) {
		for _, m := range ldapDomainRe.FindAllStringIndex(text, -1) {
			if startsWord(text, m[0]) {
				names, _, _ := ldapNames(text[m[0]:m[1]])
				out = append(out, laterFind{m[0], m[1], strings.Join(names, ".")})
			}
		}
	}
	return out
}

// isLaterFind reports whether its pass would replace f. A name that holds a
// placeholder already is left as it is.
func (e *Engine) isLaterFind(f laterFind, text string) bool {
	if len(e.store.AlreadyTokenizedSpans(text[f.start:f.end])) > 0 || len(e.store.AlreadyTokenizedSpans(f.plain)) > 0 {
		return false
	}
	in, _, err := e.findIn(f.plain, nil, false)
	return err != nil || len(in) > 0
}

// overlapping returns those of dets, which are in order and do not overlap
// each other, that overlap [start, end).
func overlapping(dets []Detection, start, end int) []Detection {
	i, _ := slices.BinarySearchFunc(dets, start+1, func(d Detection, at int) int { return cmp.Compare(d.End, at) })
	n := i
	for n < len(dets) && dets[n].Start < end {
		n++
	}
	return dets[i:n]
}

// leavesText reports whether there is more than signs in text[start:end]
// outside won.
func leavesText(won []Detection, start, end int, text string) bool {
	isText := func(s string) bool {
		return strings.IndexFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) >= 0
	}
	for _, d := range overlapping(won, start, end) {
		if start < d.Start && isText(text[start:d.Start]) {
			return true
		}
		start = d.End
	}
	return start < end && isText(text[start:end])
}

func isBlocked(d Detection) bool { return len(d.Lookups) > 0 && d.Lookups[0].byRule }

// asOne is the match for group, which overlap and reach to end: the block
// entry that is all of it, or one with the label of the first in it. It has
// the values of the others behind its own.
func asOne(group []Detection, end int, text string) Detection {
	if len(group) == 1 {
		return group[0]
	}
	start := group[0].Start
	i := slices.IndexFunc(group, func(d Detection) bool { return isBlocked(d) && d.Start == start && d.End == end })
	if i < 0 {
		i = slices.IndexFunc(group, isBlocked)
	}
	one := blockedAs(group[i], start, end, text)
	for _, d := range group {
		if !isBlocked(d) {
			one.Lookups = append(one.Lookups, d.Lookups...)
		}
	}
	if len(one.Lookups) > 1 {
		one.Format = func(tokens []string) string { return tokens[0] }
	}
	return one
}

// blockedAs is text[start:end] replaced as the block entry of b is.
func blockedAs(b Detection, start, end int, text string) Detection {
	lk := b.Lookups[0]
	lk.Real = text[start:end]
	return Detection{Start: start, End: end, Lookups: []lookup{lk}}
}

// dropEscapeLetters settles whose the letter of a written "\n", "\t" or "\r"
// is. With "nmaria" known, that is what "\nMaria Quill" starts with; but where
// a block entry starts right after the letter, it is the escape's, and the
// match without it counts. In a login, "ACMEBANK\tharlow", it is the user's,
// if the entry does not go on behind the login.
func dropEscapeLetters(dets []Detection, text string) []Detection {
	first := map[int]Detection{} // the longest block entry by its start
	for _, d := range dets {
		if s := d.Start; isBlocked(d) && s > 1 && text[s-2] == '\\' && (text[s-1] == 'n' || text[s-1] == 't' || text[s-1] == 'r') {
			if b, ok := first[s]; !ok || b.End < d.End {
				first[s] = d
			}
		}
	}
	if len(first) == 0 {
		return dets
	}
	domainEnds := map[int]bool{}
	for _, d := range dets {
		if t := d.Lookups[0].Type; t == tokenstore.EntityWinDomain || t == tokenstore.EntityWinDomainForm {
			domainEnds[d.End] = true
		}
	}
	isLogin := func(d Detection) bool {
		t := d.Lookups[0].Type
		return (t == tokenstore.EntityWinUser || t == tokenstore.EntityWinUserForm) &&
			domainEnds[len(strings.TrimRight(text[:d.Start], `\`))]
	}
	reach := map[int]int{} // how far the matches from there go
	for _, d := range dets {
		if _, ok := first[d.Start]; ok {
			reach[d.Start] = max(reach[d.Start], d.End)
		}
	}
	out := make([]Detection, 0, len(dets))
	for _, d := range dets {
		b, ok := first[d.Start+1]
		switch {
		case !ok || isBlocked(d) || d.End >= b.End && isLogin(d):
			out = append(out, d)
		case d.End > reach[b.Start]:
			out = append(out, blockedAs(b, b.Start, d.End, text))
		}
	}
	return out
}
