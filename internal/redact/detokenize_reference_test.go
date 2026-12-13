package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// The regexes Detokenize matched placeholders with before it matched each
// pattern's core and checked the boundary in code (see boundaryCore).
// They are kept as the reference TestDetokenize_CoreMatchingEqualsRegex
// holds the new matching to.

var (
	domainTokenRe     = regexp.MustCompile(`(?:^|[^0-9A-Za-z])(` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16})`)
	emailLocalTokenRe = regexp.MustCompile(`(?:^|[^0-9A-Za-z])(` + regexp.QuoteMeta(tokenstore.TokenEmailLocalPrefix) + `[0-9a-f]{12})`)
)

// wrapDetokenizeBoundary rewrites one tokenPatterns entry's source into
// a self-contained alternative for combinedTokenPatternRe: a leading \b
// (if present) is replaced with the same underscore-safe boundary
// domainLabelUnicodeRe uses in unicode_domain.go (RE2 treats "_" as a word
// character, so a bare \b never fires between an underscore and this
// token's first character; see engine.go's doc comment above
// domainTokenCore), and EVERY pattern gets its own capture group around
// its actual content, so the token is the first group that matched:
// group 0 may also include a consumed boundary character ahead of it.
//
// The capture group also gives every sub-pattern its own group boundary
// for (?i) flag scoping (RE2 scopes an inline flag to its enclosing
// group; without one, Razorpay's leading "(?i)" would apply to every
// pattern listed after it too).
func wrapDetokenizeBoundary(pattern string) string {
	if rest, ok := strings.CutPrefix(pattern, `\b`); ok {
		return `(?:^|[^0-9A-Za-z])(` + rest + `)`
	}
	return `(` + pattern + `)`
}

// combinedTokenPatternRe merges every tokenPatterns entry into one
// alternation, in order; at each position the first alternative that
// matches wins.
var combinedTokenPatternRe = func() *regexp.Regexp {
	parts := make([]string, len(tokenPatterns))
	for i, re := range tokenPatterns {
		parts[i] = wrapDetokenizeBoundary(re.String())
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}()
