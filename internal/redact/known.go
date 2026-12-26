package redact

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// knownValues finds, in any text, the label-only secrets the store has
// already tokenized (see tokenstore.LabelOnlyValues): passwords, bearer
// tokens, labelled hashes and keys.
//
// Those values are detected only by the label beside them. After one is
// redacted, Claude's reply is restored for the operator, and Claude Code
// sends it back as history on every later request, usually without the
// label: "the decoded file gives the password as Winter#2024x". Seen
// live in a 20-turn session, the password went upstream from the next
// turn on. Searching for every value already known closes that, and
// gives each occurrence the token it already has.
//
// The search is one regexp alternation over the known values, rebuilt
// only when the store's set changes.
type knownValues struct {
	mu  sync.Mutex
	ver uint64
	re  *regexp.Regexp
	typ map[string]tokenstore.EntityType
	// order lists every eligible value in the order this type saw it
	// arrive, with orderVer the store version it arrived at: never lower
	// than the version that added it. A value removed (`tokens remove`)
	// and added again is appended again, at its new version: a text
	// cached while it was gone holds it in clear and must be rescanned.
	// See knownAddedSinceIn.
	order    []string
	orderVer []uint64
}

// knownValueMinLen and knownValueEligible keep this pass from turning a
// weak password into a word redacted everywhere: "admin" or "123456" as a
// password would otherwise take every later "admin" or "123456" with it.
// Those still get redacted next to their label; they just aren't chased
// through unlabelled text.
const knownValueMinLen = 6

func knownValueEligible(v string) bool {
	if utf8.RuneCountInString(v) < knownValueMinLen || strings.ContainsAny(v, "\n\r") {
		return false
	}
	var lower, upper, digit, other bool
	for _, r := range v {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	return classes >= 2
}

func (k *knownValues) current(store *tokenstore.Store) (*regexp.Regexp, map[string]tokenstore.EntityType) {
	ver := store.LabelOnlyVersion()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.typ != nil && k.ver == ver {
		return k.re, k.typ
	}
	values, ver := store.LabelOnlyValues()
	typ := make(map[string]tokenstore.EntityType, len(values))
	var alts []string
	add := func(v string, t tokenstore.EntityType) {
		eligible := knownValueEligible(v) && !isEverydayValue(v)
		if t == tokenstore.EntityWinDomain || t == tokenstore.EntityWinUser {
			// Windows takes any letter case. Each spelling that turns up has a
			// placeholder of its own, so that it comes back as it was.
			eligible = isRareName(v)
			v = anyCase + strings.ToLower(v)
		}
		if t == tokenstore.EntityTenant { // no everyday word; see withTenant
			eligible = true
			v = anyCase + strings.ToLower(v)
		}
		if _, ok := typ[v]; !ok && eligible {
			typ[v] = t
			alts = append(alts, v)
		}
	}
	for v, t := range values {
		add(v, t)
		if t == tokenstore.EntityPassword {
			// In a link a password is encoded. Each spelling has a
			// placeholder of its own, so that it comes back as it was.
			for _, other := range urlSpellings(v) {
				add(other, t)
			}
		}
		if t == tokenstore.EntityPasswordHash && len(v) >= 32 && isHex(v) {
			// Tools write a hash in either letter case. The other one gets a
			// placeholder of its own, so that it comes back as it was.
			add(strings.ToLower(v), t)
			add(strings.ToUpper(v), t)
		}
	}
	for _, name := range store.NamesAlone() {
		if _, ok := typ[anyCase+name]; !ok && isRareName(name) && !roleNames[name] {
			typ[anyCase+name] = tokenstore.EntityEmailLocal
			alts = append(alts, anyCase+name)
		}
	}
	// A connection string is stored as "user:pass@host", and its password
	// is repeated without the rest. The whole login is looked for only when
	// the password is too weak for that ("root:root"): with both, a text
	// sent with the password's placeholder in it would change later to the
	// login's, and the provider's prompt cache would miss.
	for v, t := range values {
		if t != tokenstore.EntityConnString {
			continue
		}
		login := v[:max(0, strings.LastIndexByte(v, '@'))]
		if _, pass, ok := strings.Cut(login, ":"); ok {
			if knownValueEligible(pass) && !isEverydayValue(pass) {
				add(pass, tokenstore.EntityPassword)
			} else {
				add(login, t)
			}
		}
	}
	// Longest first, so a value that contains another wins the match.
	slices.SortFunc(alts, func(a, b string) int { return len(b) - len(a) })
	var re *regexp.Regexp
	if len(alts) > 0 {
		quoted := make([]string, len(alts))
		for i, a := range alts {
			if name, ok := strings.CutPrefix(a, anyCase); ok {
				quoted[i] = "(?i:" + regexp.QuoteMeta(name) + ")"
				continue
			}
			quoted[i] = regexp.QuoteMeta(a)
		}
		re = regexp.MustCompile(strings.Join(quoted, "|"))
	}
	// Appended when absent from the previous set, not only when never
	// seen before. A removal between two calls is always observed: a text
	// cached in between was tokenized, which calls current.
	for _, a := range alts {
		if _, had := k.typ[a]; !had {
			k.order = append(k.order, a)
			k.orderVer = append(k.orderVer, ver)
		}
	}
	k.ver, k.re, k.typ = ver, re, typ
	return re, typ
}

// knownAddedSinceIn reports whether text contains a value that became known
// after store version since. Tokenize's output depends on the known
// values only through the ones its text contains, so a result cached at
// version since is still exact when this is false; see Engine.Tokenize.
// A plain substring test, looser than knownValueDetections' boundary
// rules, so it can only send a text to a full rescan it did not need.
func (e *Engine) knownAddedSinceIn(text string, since uint64) bool {
	e.known.current(e.store)
	k := &e.known
	k.mu.Lock()
	defer k.mu.Unlock()
	i, _ := slices.BinarySearch(k.orderVer, since+1)
	lower := ""
	for ; i < len(k.order); i++ {
		if name, ok := strings.CutPrefix(k.order[i], anyCase); ok {
			if lower == "" {
				lower = strings.ToLower(text)
			}
			if strings.Contains(lower, name) {
				return true
			}
		} else if strings.Contains(text, k.order[i]) {
			return true
		}
	}
	return false
}

// anyCase marks a known value that is looked for in any letter case; it is
// followed by the value in small letters.
const anyCase = "\x00"

// typeOfKnown returns the type of val, which one of the known values matched.
func typeOfKnown(typ map[string]tokenstore.EntityType, val string) tokenstore.EntityType {
	if t, ok := typ[val]; ok {
		return t
	}
	return typ[anyCase+strings.ToLower(val)]
}

// knownValueDetections returns a detection for every occurrence in text
// of a known label-only value that stands on its own: not glued to a
// letter or digit on a side where the value itself starts or ends with
// one, so "Winter#2024x" is found in "is Winter#2024x." but not inside
// "Winter#2024xyz".
func (e *Engine) knownValueDetections(text string) []Detection {
	re, typ := e.known.current(e.store)
	if re == nil {
		return nil
	}
	var out []Detection
	for _, loc := range re.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		val := text[start:end]
		if first, _ := utf8.DecodeRuneInString(val); isWordRune(first) {
			if prev, _ := utf8.DecodeLastRuneInString(text[:start]); start > 0 && isWordRune(prev) {
				continue
			}
		}
		if last, _ := utf8.DecodeLastRuneInString(val); isWordRune(last) {
			if next, _ := utf8.DecodeRuneInString(text[end:]); end < len(text) && isWordRune(next) {
				continue
			}
		}
		t := typeOfKnown(typ, val)
		if t == "" {
			continue // a letter that folds to one of another alphabet
		}
		if t == tokenstore.EntityTenant && e.isAllowedTenant(strings.ToLower(val)) {
			continue
		}
		if t == tokenstore.EntityWinDomain || t == tokenstore.EntityWinUser || t == tokenstore.EntityEmailLocal {
			// "jdoe" is not in "jdoe_x" or "x-jdoe".
			if start > 0 && strings.IndexByte("_-", text[start-1]) >= 0 || end < len(text) && strings.IndexByte("_-", text[end]) >= 0 {
				continue
			}
		}
		d := simpleDetection(start, end, val, t)
		if t == tokenstore.EntityEmailLocal {
			d.need = needMailOf(text, end, strings.ToLower(val))
		}
		out = append(out, d)
	}
	return out
}

// letterCases returns name in small letters, in capitals and with a capital.
func letterCases(name string) []string {
	low := strings.ToLower(name)
	if low == "" {
		return nil
	}
	return []string{low, strings.ToUpper(name), strings.ToUpper(low[:1]) + low[1:]}
}

// urlSpellings returns the other ways to write a password: decoded, if it is
// encoded as in a URL, or encoded, all of it or only where a link needs it.
func urlSpellings(v string) (out []string) {
	if strings.Contains(v, "%") {
		if plain, err := url.PathUnescape(v); err == nil && plain != v && utf8.ValidString(plain) {
			return []string{plain}
		}
	}
	form := url.QueryEscape(v)
	script := strings.NewReplacer("%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(form) // JavaScript's encodeURIComponent
	for _, encoded := range []string{form, strings.ReplaceAll(form, "+", "%20"), script, strings.ReplaceAll(script, "+", "%20"), url.PathEscape(v), url.UserPassword("", v).String()[1:]} {
		for _, s := range []string{encoded, lowerEscapes(encoded)} {
			if s != v && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

var percentEscapeRe = regexp.MustCompile(`%[0-9A-F]{2}`)

func lowerEscapes(s string) string { return percentEscapeRe.ReplaceAllStringFunc(s, strings.ToLower) }

func isHex(s string) bool {
	return strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}
