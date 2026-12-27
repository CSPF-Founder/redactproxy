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
// The search looks each place of the text up in the sorted values (see
// valueIndex), which are sorted again only when the store's set changes.
type knownValues struct {
	mu  sync.Mutex
	ver uint64
	typ map[string]tokenstore.EntityType
	// order lists every eligible value in the order this type saw it
	// arrive, with orderVer the store version it arrived at: never lower
	// than the version that added it. A value removed (`tokens remove`)
	// and added again is appended again, at its new version: a text
	// cached while it was gone holds it in clear and must be rescanned.
	// See knownAddedSinceIn.
	order    []string
	orderVer []uint64
	// exact finds the values as they are written, names those looked for in
	// any letter case.
	exact, names *valueIndex
	// alts and inLinks keep what lookedFor and urlSpellings returned: with
	// thousands of values known, one more is quick to add.
	alts    map[typedValue]string
	inLinks map[string][]string
}

type typedValue struct {
	value string
	typ   tokenstore.EntityType
}

// lookedFor returns what is looked for to find v everywhere, or "" if v is
// left to the detectors.
func lookedFor(v string, t tokenstore.EntityType) string {
	switch t {
	case tokenstore.EntityWinDomain, tokenstore.EntityWinUser:
		// Windows takes any letter case. Each spelling that turns up has a
		// placeholder of its own, so that it comes back as it was.
		if isRareName(v) {
			return anyCase + strings.ToLower(v)
		}
	case tokenstore.EntityTenant: // no everyday word; see withTenant
		return anyCase + strings.ToLower(v)
	default:
		if knownValueEligible(v) && !isEverydayValue(v) {
			return v
		}
	}
	return ""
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

func (k *knownValues) current(store *tokenstore.Store) (exact, names *valueIndex, types map[string]tokenstore.EntityType) {
	ver := store.LabelOnlyVersion()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.typ != nil && k.ver == ver {
		return k.exact, k.names, k.typ
	}
	values, ver := store.LabelOnlyValues()
	if k.alts == nil {
		k.alts, k.inLinks = map[typedValue]string{}, map[string][]string{}
	}
	typ := make(map[string]tokenstore.EntityType, len(values))
	var alts []string
	add := func(v string, t tokenstore.EntityType) {
		of := typedValue{v, t}
		alt, ok := k.alts[of]
		if !ok {
			alt = lookedFor(v, t)
			k.alts[of] = alt
		}
		if _, ok := typ[alt]; !ok && alt != "" {
			typ[alt] = t
			alts = append(alts, alt)
		}
	}
	// A name can be known at a provider and as a Windows domain or user, in
	// other letters. The first of these types counts, the one that is found
	// in most places, so that the order of the map does not matter.
	for _, first := range []tokenstore.EntityType{tokenstore.EntityTenant, tokenstore.EntityWinDomain} {
		for v, t := range values {
			if t != first {
				continue
			}
			add(v, t)
			if name, ok := strings.CutPrefix(k.alts[typedValue{v, t}], anyCase); ok && t == tokenstore.EntityWinDomain {
				typ[loginDomain+name] = t
			}
		}
	}
	for v, t := range values {
		add(v, t)
		if t == tokenstore.EntityPassword {
			// In a link a password is encoded. Each spelling has a
			// placeholder of its own, so that it comes back as it was.
			others, ok := k.inLinks[v]
			if !ok {
				others = urlSpellings(v)
				k.inLinks[v] = others
			}
			for _, other := range others {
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
	// Appended when absent from the previous set, not only when never
	// seen before. A removal between two calls is always observed: a text
	// cached in between was tokenized, which calls current.
	for _, a := range alts {
		if _, had := k.typ[a]; !had {
			k.order = append(k.order, a)
			k.orderVer = append(k.orderVer, ver)
		}
	}
	added := make(map[string]uint64, len(alts))
	for i, v := range k.order {
		added[v] = k.orderVer[i] // the last time counts
	}
	var asWritten, anyCased []string
	folded := map[string]uint64{}
	for _, a := range alts {
		if name, ok := strings.CutPrefix(a, anyCase); ok {
			name = foldCase(name).text
			anyCased = append(anyCased, name)
			folded[name] = max(folded[name], added[a])
		} else {
			asWritten = append(asWritten, a)
		}
	}
	k.exact, k.names = newValueIndex(asWritten, added), newValueIndex(anyCased, folded)
	k.ver, k.typ = ver, typ
	return k.exact, k.names, typ
}

// fewNewValues are looked for one by one, which is quicker for so few.
const fewNewValues = 16

// knownAddedSinceIn reports whether text contains a value that became known
// after store version since. Tokenize's output depends on the known
// values only through the ones its text contains, so a result cached at
// version since is still exact when this is false; see Engine.Tokenize.
// A plain substring test, looser than knownValueDetections' boundary
// rules, so it can only send a text to a full rescan it did not need.
func (e *Engine) knownAddedSinceIn(text string, since uint64) bool {
	exact, names, _ := e.known.current(e.store)
	k := &e.known
	k.mu.Lock()
	defer k.mu.Unlock()
	i, _ := slices.BinarySearch(k.orderVer, since+1)
	if len(k.order)-i > fewNewValues {
		return exact.hasNewer(text, since) || names.hasNewer(foldCase(text).text, since)
	}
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

// loginDomain, in front of a name in small letters, marks it as known as a
// Windows domain, whatever else it is known as.
const loginDomain = "\x00\x00"

// typeOfKnown returns the type of val, which one of the known values matched.
func typeOfKnown(typ map[string]tokenstore.EntityType, val string) tokenstore.EntityType {
	if t, ok := typ[val]; ok {
		return t
	}
	return typ[anyCase+strings.ToLower(val)]
}

// knownMatches returns where text has a known value, from left to right and
// of two at one place the longer one.
func knownMatches(text string, exact, names *valueIndex) (out [][2]int) {
	folded := foldCase(text)
	for i := 0; i < len(folded.text); {
		start := folded.origin(i)
		end := start + exact.longest(text, start)
		if n := names.longest(folded.text, i); n > 0 && start+n >= end {
			end = folded.origin(i + n)
		}
		if end > start {
			out = append(out, [2]int{start, end})
		}
		for i++; i < len(folded.text) && (folded.origin(i) < end || folded.origin(i) == start); i++ {
		}
	}
	return out
}

// knownValueDetections returns a detection for every occurrence in text
// of a known label-only value that stands on its own: not glued to a
// letter or digit on a side where the value itself starts or ends with
// one, so "Winter#2024x" is found in "is Winter#2024x." but not inside
// "Winter#2024xyz".
func (e *Engine) knownValueDetections(text string) []Detection {
	exact, names, typ := e.known.current(e.store)
	if len(typ) == 0 {
		return nil
	}
	var out []Detection
	for _, loc := range knownMatches(text, exact, names) {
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
			if t = typ[loginDomain+strings.ToLower(val)]; t == "" {
				continue
			}
		}
		if t == tokenstore.EntityWinDomain || t == tokenstore.EntityWinUser || t == tokenstore.EntityEmailLocal {
			// "jdoe" is not in "jdoe_x" or "x-jdoe".
			if start > 0 && strings.IndexByte("_-", text[start-1]) >= 0 || end < len(text) && strings.IndexByte("_-", text[end]) >= 0 {
				continue
			}
		}
		d := simpleDetection(start, end, val, t)
		if t == tokenstore.EntityTenant {
			d.Lookups[0].label = tenantLabel
		}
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
