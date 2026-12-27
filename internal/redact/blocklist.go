package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// NewBlockDetector builds a Detector from user-supplied patterns: the
// exact-string or regex "always redact this" entries a config file or
// the setup wizard produces (see the internal/rules package). Every
// pattern here is a *regexp.Regexp compiled through Go's standard
// regexp package: same RE2 engine as every built-in detector, so a
// user-authored pattern is exactly as immune to ReDoS as any pattern
// in this codebase, and that guarantee doesn't get weaker just because
// the pattern text came from a config file instead of source code.
//
// Each match is fully opaque (EntityCustomBlock); there's no
// structure worth preserving since the value could be anything a real
// engagement needs redacted that no built-in detector covers (a
// customer name variant, an internal project codename, ...).
func NewBlockDetector(patterns []*regexp.Regexp) Detector {
	return NewLabelledBlockDetector(patterns, nil)
}

// NewLabelledBlockDetector is NewBlockDetector with a label for each pattern,
// which its placeholders show: "tok-blocked-name-<hex>". "" is for none.
func NewLabelledBlockDetector(patterns []*regexp.Regexp, labels []string) Detector {
	d := blockDetector{patterns: patterns, labels: labels}
	for _, re := range patterns {
		whole, err := regexp.Compile(`\A(?:` + re.String() + `)\z`)
		if err != nil {
			whole = nothingRe // too long with the ends added
		}
		d.whole = append(d.whole, whole)
	}
	return d
}

var nothingRe = regexp.MustCompile(`[^\x{0}-\x{10FFFF}]`)

type blockDetector struct {
	patterns []*regexp.Regexp
	whole    []*regexp.Regexp // the same, for a text that is nothing else
	labels   []string         // of the pattern with the same index; may be shorter
}

func (d blockDetector) label(i int) string {
	if i < len(d.labels) {
		return d.labels[i]
	}
	return ""
}

// blockRules returns the block entries of all active detectors.
func (e *Engine) blockRules() (all blockDetector) {
	for _, d := range *e.detectors.Load() {
		if bd, ok := d.(blockDetector); ok {
			all.labels = append(all.labels, make([]string, len(all.patterns)-len(all.labels))...)
			all.patterns = append(all.patterns, bd.patterns...)
			all.whole = append(all.whole, bd.whole...)
			all.labels = append(all.labels, bd.labels...)
		}
	}
	return all
}

// typeToMint is lk's type with what its placeholder is to show: the label, or
// the prefix of a key.
func (e *Engine) typeToMint(lk lookup) tokenstore.EntityType {
	if lk.label == "" && lk.Type != tokenstore.EntityBearerToken {
		return tokenstore.KeyType(lk.Type, lk.Real)
	}
	if _, ok := e.store.LookupToken(lk.Real); ok {
		return lk.Type // it keeps the one it has
	}
	if lk.label == "" {
		return tokenKind(lk.Real)
	}
	rules, label := e.blockRules(), lk.label
	if !lk.byRule && (lk.Type == tokenstore.EntityCustomBlock || lk.Type == tokenstore.EntityTenant) {
		// What the user says about the value goes first, also if it is nothing.
		if i := slices.IndexFunc(rules.whole, func(re *regexp.Regexp) bool { return re.MatchString(lk.Real) }); i >= 0 {
			label = rules.label(i)
		}
	}
	if slices.ContainsFunc(rules.patterns, func(re *regexp.Regexp) bool { return re.MatchString(label) }) {
		if label = ""; lk.Type != tokenstore.EntityCustomBlock && lk.Type != tokenstore.EntityTenant {
			return lk.Type
		}
	}
	return tokenstore.LabelledType(lk.Type, label)
}

// invisibleChars are characters that show nothing but break a match: a
// zero-width space, joiners and the word joiner, a byte-order mark, and
// the soft hyphen that text copied from web pages carries inside words.
const invisibleChars = "\u200B\u200C\u200D\u2060\uFEFF\u00AD"

// withoutInvisible returns text with invisibleChars removed, and for each
// byte offset in it (plus its end) the matching offset in text.
func withoutInvisible(text string) (string, []int) {
	var b strings.Builder
	offsets := make([]int, 0, len(text)+1)
	for i, r := range text {
		if strings.ContainsRune(invisibleChars, r) {
			continue
		}
		for n := utf8.RuneLen(r); n > 0; n-- {
			offsets = append(offsets, i+utf8.RuneLen(r)-n)
		}
		b.WriteRune(r)
	}
	offsets = append(offsets, len(text))
	return b.String(), offsets
}

func (d blockDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	// Only text that holds an invisible character, which is rare, pays
	// for the second scan; a value found there maps back to its bytes in
	// text, invisible characters included, so it restores exactly.
	scan, offsets := text, []int(nil)
	if strings.ContainsAny(text, invisibleChars) {
		scan, offsets = withoutInvisible(text)
	}
	for i, re := range d.patterns {
		for _, loc := range re.FindAllStringIndex(scan, -1) {
			if offsets != nil {
				loc = []int{offsets[loc[0]], offsets[loc[1]]}
			}
			val := text[loc[0]:loc[1]]
			if strings.HasPrefix(val, tokenstore.TokenCustomBlockPrefix) {
				continue // already a token
			}
			det := simpleDetection(loc[0], loc[1], val, tokenstore.EntityCustomBlock)
			det.Lookups[0].byRule = true
			det.Lookups[0].label = d.label(i)
			out = append(out, det)
		}
	}
	return out, nil
}

// NewDomainBackstop builds the check for the operator's --domain entries
// (rules.Compiled.ForcedDomains) sitting as labels inside another host.
// It finds nothing in the main pass; Engine.domainBackstopPass runs it
// first, for names such as
// "www.acmecorp.com.edgekey.net" (a CDN name whose registrable domain is
// edgekey.net) or "acmecorp-com.mail.protection.outlook.com" (an MX
// name with the dots turned into dashes). The dotted form gets the
// domain's own placeholder ("tok….com"); the dashed form, which a
// domain placeholder can't be restored into, gets a block token.
func NewDomainBackstop(forced map[string]bool) Detector {
	var d domainBackstop
	for registrable := range forced {
		label, suffix, ok := strings.Cut(registrable, ".")
		if !ok || label == "" || suffix == "" {
			continue // a bare name; the block detector and domain detector cover it
		}
		// The trailing [._-] plus a letter or digit keeps this to a value
		// followed by more of a name (another label, "_full", "-subs"),
		// so an ordinary mention ending the host ("portal.acmecorp.com",
		// "acmecorp.com.") stays with the domain detector.
		pat := `(?i)` + regexp.QuoteMeta(label) + `[.\-]` + strings.ReplaceAll(regexp.QuoteMeta(suffix), `\.`, `[.\-]`) + `[._\-][a-z0-9]`
		d.entries = append(d.entries, backstopEntry{re: regexp.MustCompile(pat), registrable: registrable, suffix: suffix})
	}
	return d
}

type backstopEntry struct {
	re          *regexp.Regexp
	registrable string
	suffix      string
}

type domainBackstop struct {
	entries []backstopEntry
}

// Detect finds nothing: this detector only runs in
// Engine.domainBackstopPass, through backstopDetections.
func (domainBackstop) Detect(string) ([]Detection, error) { return nil, nil }

// backstopDetections returns the --domain values still left in text.
func (d domainBackstop) backstopDetections(text string) []Detection {
	var out []Detection
	for _, en := range d.entries {
		for _, loc := range en.re.FindAllStringIndex(text, -1) {
			loc[1] -= 2 // the separator and label character after the value
			if loc[0] > 0 && isAlnumByte(text[loc[0]-1]) {
				continue // "notacmecorp.com": part of a longer label
			}
			val := text[loc[0]:loc[1]]
			if strings.EqualFold(val, en.registrable) {
				// The suffix as stored (lower case), which is what
				// Detokenize compares the echoed suffix with.
				suffix := en.suffix
				out = append(out, Detection{
					Start: loc[0], End: loc[1],
					Lookups: []lookup{{Real: en.registrable, Type: tokenstore.EntityDomain}},
					Format:  func(tokens []string) string { return tokens[0] + "." + suffix },
				})
				continue
			}
			out = append(out, labelledDetection(loc[0], loc[1], val, "domain"))
		}
	}
	return out
}

// isAlnumByte reports whether c is an ASCII letter or digit.
func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
