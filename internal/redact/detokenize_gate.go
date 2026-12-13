package redact

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

// Most text Detokenize sees holds no credential placeholder at all, and
// combinedTokenPatternRe can't skip ahead to one: every alternative may
// start with a boundary class, so Go's matcher steps through every byte
// with the whole alternation live, about 0.5 MB/s. Every tokenPatterns
// entry needs a fixed piece of text ("FAKE-PASSWORD-", "tok-bearer-"),
// though, and a pattern whose piece isn't in the text can't match there.
// So Detokenize first checks which pieces are present, then runs an
// alternation of just those patterns, in their original order; with
// none present it does nothing. Leaving out alternatives that can't
// match anywhere in the text doesn't change which match wins anywhere.

// tokenLiteral is a fixed piece of text every match of one tokenPatterns
// entry contains. fold is set for a case-insensitive pattern.
type tokenLiteral struct {
	text string
	fold bool
}

// requiredLiteral returns the longest literal that sits directly in the
// pattern's top-level sequence, so every match contains it; ok is false
// when there is none.
func requiredLiteral(pattern string) (tokenLiteral, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return tokenLiteral{}, false
	}
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	var best tokenLiteral
	for _, s := range subs {
		if s.Op != syntax.OpLiteral {
			continue
		}
		if lit := string(s.Rune); len(lit) > len(best.text) {
			best = tokenLiteral{text: lit, fold: s.Flags&syntax.FoldCase != 0}
		}
	}
	return best, best.text != ""
}

// tokenPatternLiterals holds requiredLiteral for each tokenPatterns
// entry, in the same order. A pattern without one is refused at start:
// it would have to run on every text, which is what this avoids.
var tokenPatternLiterals = func() []tokenLiteral {
	if len(tokenPatterns) > 64 {
		panic("detokenize: more than 64 tokenPatterns; widen the pattern mask")
	}
	out := make([]tokenLiteral, len(tokenPatterns))
	for i, re := range tokenPatterns {
		lit, ok := requiredLiteral(re.String())
		if !ok {
			panic("detokenize: no fixed text in token pattern " + re.String())
		}
		out[i] = lit
	}
	return out
}()

// containsLiteral reports whether text contains lit, ignoring ASCII case
// when lit.fold is set.
func containsLiteral(text string, lit tokenLiteral) bool {
	if !lit.fold {
		return strings.Contains(text, lit.text)
	}
	n := len(lit.text)
	first := lit.text[:1]
	firsts := strings.ToLower(first) + strings.ToUpper(first)
	for i := 0; i+n <= len(text); {
		j := strings.IndexAny(text[i:], firsts)
		if j < 0 || i+j+n > len(text) {
			return false
		}
		if strings.EqualFold(text[i+j:i+j+n], lit.text) {
			return true
		}
		i += j + 1
	}
	return false
}

// tokenPatternMask returns a bit per tokenPatterns entry whose literal is
// in text.
func tokenPatternMask(text string) uint64 {
	var mask uint64
	for i, lit := range tokenPatternLiterals {
		if containsLiteral(text, lit) {
			mask |= 1 << i
		}
	}
	return mask
}

// combineTokenPatterns builds the alternation of the tokenPatterns
// entries set in mask, in their original order; see
// wrapDetokenizeBoundary for the group each one gets.
func combineTokenPatterns(mask uint64) *regexp.Regexp {
	var parts []string
	for i, re := range tokenPatterns {
		if mask&(1<<i) != 0 {
			parts = append(parts, wrapDetokenizeBoundary(re.String()))
		}
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

// tokenPatternSubsets caches combineTokenPatterns by mask. A text nearly
// always holds placeholders of one or two kinds, so few masks occur; past
// the cap, a new one is compiled for the call and not kept.
var tokenPatternSubsets = struct {
	mu sync.Mutex
	re map[uint64]*regexp.Regexp
}{re: make(map[uint64]*regexp.Regexp)}

const tokenPatternSubsetsCap = 256

func tokenPatternsFor(mask uint64) *regexp.Regexp {
	tokenPatternSubsets.mu.Lock()
	re, ok := tokenPatternSubsets.re[mask]
	tokenPatternSubsets.mu.Unlock()
	if ok {
		return re
	}
	re = combineTokenPatterns(mask)
	tokenPatternSubsets.mu.Lock()
	if len(tokenPatternSubsets.re) < tokenPatternSubsetsCap {
		tokenPatternSubsets.re[mask] = re
	}
	tokenPatternSubsets.mu.Unlock()
	return re
}
