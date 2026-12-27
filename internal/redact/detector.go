// Package redact implements PII detection and bidirectional substitution
// (real value <-> token) over arbitrary text, backed by a tokenstore.Store.
//
// Detection is deliberately regex-only (RE2 via Go's stdlib regexp, which
// cannot backtrack: safe to run against untrusted scan output or page
// content with no ReDoS risk). This trades recall for predictability and
// zero false-positive risk on report prose: names, codenames, and other
// unpatterned PII are out of scope for v1. The Detector interface exists
// so a future LLM-backed or additional rule-based detector can be added
// later without touching the substitution engine.
//
// The detection strategy here (a loose regex to find candidates, then a
// precise check (TLD allowlist, a real IP parser, a reserved-range check)
// to accept or reject each one) separates "does this look like the
// shape" from "is this actually valid", which matters because RE2 has no
// lookaround: anywhere a lookahead/lookbehind assertion would normally
// narrow the candidate regex itself, the equivalent here is a post-match
// Go check instead.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// lookup is one (real value, entity type) pair that needs a token. Most
// Detections need exactly one; an email needs two (a local-part token
// and a shared org-domain token) combined by Format into one piece of
// replacement text.
type lookup struct {
	Real string
	Type tokenstore.EntityType
	// was, if set, is the form older versions stored the value in. One
	// that is in the store keeps its token.
	was string
	// label says what the value is, in the placeholder of a type that shows
	// it. byRule is set on a match of a block entry, whose label it is, if
	// it has one.
	label  string
	byRule bool
}

// Detection is a single real-value match found in text, in byte offsets
// into that exact text, plus the token lookup(s) needed to redact it and
// (optionally) how to combine their results into the final replacement.
type Detection struct {
	Start, End int
	Lookups    []lookup
	// Format combines the resolved tokens (same order as Lookups) into
	// the final replacement text. nil means "exactly one lookup, use its
	// token directly", the common case for IPs, phone numbers, and a
	// domain with no subdomain structure to reconstruct.
	Format func(tokens []string) string
	// PreserveIfUnknown marks a detection whose match is more likely a
	// coincidentally domain- or address-shaped word than a real value:
	// a version written like an address ("version 11.2.0.4"; see
	// isVersionNumber), or a domain-shaped word, e.g. "login.com" as a
	// bare URL PATH segment ("/xyz/login.com"), as opposed to a host
	// ("https://login.com") or a
	// query-parameter value ("?to=login.com/phish", a plausible redirect
	// target). Tokenizing it unconditionally would destroy a semantic cue
	// Claude may need (this is a login page) for no privacy benefit in
	// the common case where it isn't really a second domain at all. When
	// true, the engine only tokenizes this match if its first lookup's
	// real value (the registrable domain, or the address's network) is
	// ALREADY a known real value in the store (established via
	// some other, non-path-segment mention, in this call or a prior one);
	// otherwise it's left as literal text. See domainDetector.Detect
	// for how the position is classified.
	PreserveIfUnknown bool
	// ofDomain, if set, is the value that has to be known in place of the
	// first lookup's: the Windows domain, or block entry, in front of a
	// user name that could be something else.
	ofDomain string
	// loginOf is the domain of a login known by its form alone. If that is
	// a known one, the login is proven; see settle.
	loginOf string
	// hostIP is set on a domain or email detection whose host carries an
	// IPv4 address, for the allow list; see withHostIP and filterAllowed.
	hostIP *hostIP
	// exact marks a match whose position settles where it ends: it wins
	// over a longer one from the same start. In "alice:Pass2024@host.com"
	// after an Impacket script the password is no email's local part.
	exact bool
	// also are values that go with the match and are stored, though the
	// replacement does not show them; see resolveBlocked.
	also []lookup
	// need, if set, is a name that has to be known; see settleNames.
	need *need
	// written is the address, or the domain, the match stands for, where the
	// text does not show it as one; for the allow list.
	written string
	// cased is a domain with capitals as it is written, if it can be a name in
	// code as well; see writtenCase.
	cased string
}

// simpleDetection builds a Detection with exactly one lookup and no
// reconstruction: the token itself is the whole replacement.
func simpleDetection(start, end int, real string, typ tokenstore.EntityType) Detection {
	return Detection{Start: start, End: end, Lookups: []lookup{{Real: real, Type: typ}}}
}

// labelledDetection is one for a value that has no type of its own; label
// says in its placeholder what it is.
func labelledDetection(start, end int, real, label string) Detection {
	return Detection{Start: start, End: end, Lookups: []lookup{{Real: real, Type: tokenstore.EntityCustomBlock, label: label}}}
}

// wholeMatchDetector covers the shape most vendor-credential detectors
// share exactly: one regex, whole match is the secret, fully opaque
// (EntityXxx with no Format), skip anything that's already one of this
// tool's own tokens. Everything genuinely detector-specific about those
// (why the pattern is shaped the way it is, what it deliberately doesn't
// match) lives on the regex's own doc comment, which is where a reader
// looking to change detection behavior goes; the loop underneath was
// identical copy-paste in every case.
//
// tokenMarker is the exact constant tokenstore mints for this entity,
// NOT the bare string "FAKE" the hand-written copies each checked for.
// That mattered: "FAKE" appears inside most, but not all, of the minted
// prefixes, and it's a plain 4-character substring, so a REAL credential
// that happens to contain it anywhere (routine for a 40-to-300-character
// random secret, and these detectors match uppercase alphanumerics) was
// silently treated as already-tokenized and passed through the proxy
// unredacted. Checking the full minted marker instead makes a
// coincidental match effectively impossible, and ties each detector to
// the constant it's actually guarding against rather than a shared magic
// string.
type wholeMatchDetector struct {
	re          *regexp.Regexp
	entity      tokenstore.EntityType
	tokenMarker string
}

// keyEnd matches the last part of a key: min to max characters of class, or
// any number from min if max is 0. A random one can end in "-", which is no
// character of a word, so that \b does not match behind it.
func keyEnd(class string, min, max int) string {
	upTo := ""
	if max > 0 {
		upTo = strconv.Itoa(max - 1)
	}
	return class + `{` + strconv.Itoa(min-1) + `,` + upTo + `}(?:-|[A-Za-z0-9_]\b)`
}

// withoutLine returns a match of re without the line of dashes behind it,
// which keyEnd takes for a part of the key, or "" if there is no key then.
func withoutLine(re *regexp.Regexp, val string) string {
	if !strings.HasSuffix(val, "---") {
		return val
	}
	key := strings.TrimRight(val, "-")
	if re.FindString(key) != key {
		return ""
	}
	return key
}

func (d wholeMatchDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range d.re.FindAllStringIndex(text, -1) {
		val := withoutLine(d.re, text[loc[0]:loc[1]])
		if val == "" {
			continue
		}
		loc[1] = loc[0] + len(val)
		if tokenstore.IsKeyPlaceholder(d.entity, val, d.tokenMarker) {
			continue // already a token
		}
		out = append(out, simpleDetection(loc[0], loc[1], val, d.entity))
	}
	return out, nil
}

// capturedMatchDetector is wholeMatchDetector for the patterns whose
// secret is capture group 1 rather than the whole match, i.e. the
// keyword-anchored ones, where the anchoring keyword and whatever sits
// between it and the value must stay as untouched literal context.
type capturedMatchDetector struct {
	re          *regexp.Regexp
	entity      tokenstore.EntityType
	tokenMarker string
}

func (d capturedMatchDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range d.re.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		val := text[start:end]
		if strings.Contains(val, d.tokenMarker) {
			continue // already a token
		}
		out = append(out, simpleDetection(start, end, val, d.entity))
	}
	return out, nil
}

// Detector finds real-value PII in text for the tokenize (real -> token)
// direction. Implementations must never match text that already looks
// like one of this tool's own tokens (see the per-detector exclusion
// checks below); otherwise tokenizing already-tokenized text would mint
// garbage entries and break idempotency.
//
// Detect returns an error for detectors that can genuinely fail (e.g. a
// future LLM-backed detector hitting a timeout or rate limit); the
// regex detectors below never do. A detector error propagates out of
// Engine.Tokenize and fails the whole call closed: a detector that
// couldn't check its share of the text must never be treated as "found
// nothing," since that would silently let real PII through undetected.
type Detector interface {
	Detect(text string) ([]Detection, error)
}

// DefaultDetectors returns the standard regex-based detector set, order
// preserved from DefaultCategorizedDetectors (the source of truth; see
// categories.go). Order does not encode priority; the engine resolves
// overlaps by match position and length, not by detector order.
func DefaultDetectors() []Detector {
	cats := DefaultCategorizedDetectors()
	out := make([]Detector, len(cats))
	for i, c := range cats {
		out[i] = c.Detector
	}
	return out
}

// --- email -------------------------------------------------------------

var ownEmailLocalTokenRe = regexp.MustCompile(`^` + regexp.QuoteMeta(tokenstore.TokenEmailLocalPrefix) + `[0-9a-f]{12}$`)

type emailDetector struct{}

var linkEscapeRe = regexp.MustCompile(`%(?:25)?[0-9A-Fa-f]{2}`)

// lowerAddress is an address in small letters, but for the escapes in it
// ("jane%2Bx@acme.com"), which come back as they were written.
func lowerAddress(address string) string {
	low := strings.ToLower(address)
	if len(low) != len(address) {
		return low
	}
	b := []byte(low)
	for _, m := range linkEscapeRe.FindAllStringIndex(address, -1) {
		copy(b[m[0]:m[1]], address[m[0]:m[1]])
	}
	return string(b)
}

// escapedLocalRe is the front of an email name written with its dots
// escaped, as in a regex ("jane\." in "jane\.roe@acme.com"), up to where
// emailUnicodeRe's match starts.
var escapedLocalRe = regexp.MustCompile(`[A-Za-z0-9_%+-][A-Za-z0-9._%+-]*(?:\\{1,2}[.+][A-Za-z0-9._%+-]*)*\\{1,2}[.+]?$`)

// escapedLocalStart returns where the email name matched from start really
// begins: earlier, if an escaped dot cut its front off. The name is stored
// with its escapes, so it is restored as written.
func escapedLocalStart(text string, start int) int {
	before := text[max(0, start-100):start]
	loc := escapedLocalRe.FindStringIndex(before)
	if loc == nil || before[len(before)-1] == '\\' && text[start] != '.' && text[start] != '+' {
		return start // no escape, or "\n" or a path
	}
	return start - len(before) + loc[0]
}

// writtenRuneRe is the rest of a "\u003c" or "\x3c" in front of a name, as
// JSON and code write a "<".
var writtenRuneRe = regexp.MustCompile(`^(u00[0-7][0-9a-fA-F]|x[2-7][0-9a-fA-F])[A-Za-z0-9]`)

// afterWrittenRune returns how much of name, behind a backslash, belongs to
// the escape.
func afterWrittenRune(name string) int {
	if m := writtenRuneRe.FindStringSubmatchIndex(name); m != nil {
		return m[3]
	}
	return 0
}

// An email is redacted as (local-part token) + "@" + (structure-
// preserving domain reconstruction; see domainReplacement). The local
// part is kept fully opaque even though subdomain labels aren't: a
// subdomain label is infrastructure/role metadata ("admin", "ns1"), but
// an email local part is very often a real person's name, and preserving
// it would buy nothing.
func (emailDetector) Detect(text string) ([]Detection, error) {
	out := append(mailNames(text), personalPaths(text)...)
	for _, cand := range findEmailCandidates(text) {
		// Validate against Clean (invisible/format characters stripped):
		// the domain-part split below, and domainReplacement's own
		// public-suffix lookup, do their own dot-splitting and suffix
		// matching that an embedded invisible character breaks the same
		// way an ASCII-only regex truncates on one -- see
		// domainCandidate's doc comment.
		lowerClean := strings.ToLower(cand.Clean)

		at := strings.LastIndexByte(lowerClean, '@')
		if at == -1 {
			continue // regex guarantees an "@", but never trust a match blindly
		}
		localPart, domainPart := lowerClean[:at], lowerClean[at+1:]

		if ownEmailLocalTokenRe.MatchString(localPart) || isOwnDomainToken(domainPart) {
			continue // already a token
		}
		if strings.HasPrefix(cand.Clean[:at], "ATBB") {
			// Not actually an email: a Bitbucket app password in git-URL
			// form ("user:ATBBxxxx@bitbucket.org") happens to be
			// syntactically indistinguishable from local@domain, but its
			// "local part" is a case-SENSITIVE credential. Lowercasing it
			// (as this detector does for every real email local part)
			// would corrupt the password on restore; bitbucketDetector
			// claims it instead, case preserved exactly.
			continue
		}
		if isReservedDomain(domainPart) {
			continue // e.g. user@example.com: reserved, never a real target
		}

		domainRepl, dparts, ok := domainReplacement(domainPart)
		if !ok {
			continue
		}

		// Map back to the ORIGINAL text for both the redaction span and
		// what actually gets stored as each token's real value, so an
		// invisible/format character that was part of the real address
		// (rather than an artifact this detector is looking past) is
		// never silently dropped from what a later detokenize restores;
		// see domainCandidate's doc comment.
		start := escapedLocalStart(text, cand.ToOrig(0))
		end := cand.ToOrig(len(cand.Clean))
		if start > 0 && text[start-1] == '\\' {
			n := afterWrittenRune(localPart) // "\u003cjane@acme.com\u003e"
			start += n
			localPart = localPart[n:]
		}
		if isKeyBeforeAt(text, start, cand.ToOrig(at)) {
			continue // left to the key's detector and the domain's
		}
		lowerOrigWhole := lowerAddress(text[start:end])

		if isConsumerMail[domainPart] {
			if !roleNames[localPart] {
				out = append(out, simpleDetection(start, cand.ToOrig(at), lowerOrigWhole, tokenstore.EntityEmailLocal))
			}
			continue
		}

		// Label-counted, not a bare len(domainRepl.registrable) byte
		// subtraction: domainRepl.registrable came from domainPart
		// (lowercased), and strings.ToLower does not preserve UTF-8
		// byte length for every rune, so its length cannot be trusted
		// as an offset into cand.Clean's own (unlowered) byte space;
		// see lastNLabels' doc comment. "at" itself IS safe to index
		// cand.Clean with directly: the local part's own character
		// class is ASCII-only (see emailUnicodeRe), so lowercasing it
		// can never shift "@"'s byte position between cand.Clean and
		// lowerClean.
		origDomainPart := cand.Clean[at+1:]
		labelCount := strings.Count(domainRepl.registrable, ".") + 1
		registrableOrigCase := lastNLabels(origDomainPart, labelCount)
		regStart := len(cand.Clean) - len(registrableOrigCase)
		origRegistrable := strings.ToLower(text[cand.ToOrig(regStart):cand.ToOrig(len(cand.Clean))])

		out = append(out, withTenant(withHostIP(Detection{
			Start: start, End: end,
			Lookups: []lookup{
				// Keyed by the full address, not just the local part, so
				// two different mailboxes that happen to share a local
				// part at different organizations never collide.
				{Real: lowerOrigWhole, Type: tokenstore.EntityEmailLocal, was: strings.ToLower(lowerOrigWhole)},
				{Real: origRegistrable, Type: tokenstore.EntityDomain},
			},
			Format: func(tokens []string) string {
				return tokens[0] + "@" + domainRepl.format(tokens[1])
			},
		}, dparts.subdomainPrefix), dparts))
	}
	return out, nil
}

// isKeyBeforeAt reports whether the name of an address, text[start:at], is the
// key of a vendor in front of a host ("glpat-...@git.acme.com"). As a name it
// would come back in small letters.
func isKeyBeforeAt(text string, start, at int) bool {
	if at-start < 16 || !strings.ContainsAny(text[start:at], "0123456789") {
		return false
	}
	isKey := func(from int) bool {
		val := text[from:at]
		return tokenKind(val) != tokenstore.EntityBearerToken || jwtRe.FindString(val) == val || awsKeyRe.FindString(val) == val || bitbucketRe.FindString(val) == val
	}
	if start > 0 && text[start-1] == '\\' && strings.IndexByte("nrt", text[start]) >= 0 && isKey(start+1) {
		return true // behind a line break written out
	}
	if start > 0 && text[start-1] == ':' { // a Telegram key has its number in front
		number := strings.TrimRight(text[max(0, start-11):start-1], "0123456789")
		if from := max(0, start-11) + len(number); isKey(from) {
			return true
		}
	}
	return isKey(start)
}

// --- domain / hostname (bare or embedded in a URL) ----------------------
//
// Deliberately matches ONLY the hostname span, not a whole URL: for
// "curl -I https://example.com/admin?x=1" this matches just
// "example.com". Because substitution only rewrites the matched span
// (see Engine.Tokenize), the scheme, path, and query are left byte-for-
// byte untouched automatically; no separate URL-parsing detector needed.

var ownDomainTokenLabelRe = regexp.MustCompile(`^` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}$`)

// isOwnDomainToken reports whether ANY label of a dot-separated domain
// is exactly this tool's own org-token shape, not just a prefix/suffix
// check, because a token can now appear anywhere in the string (e.g.
// "ns1.tok1a2b3c4d5e6f70.co.uk", where the token is the middle label).
func isOwnDomainToken(lower string) bool {
	for label := range strings.SplitSeq(lower, ".") {
		if ownDomainTokenLabelRe.MatchString(label) {
			return true
		}
	}
	return false
}

// domainDetector's forceAsDomain, when non-nil, is the set of registrable
// domains (lowercased) that bypass looksLikeBareFilename's skip entirely;
// see DefaultCategorizedDetectorsWithForcedDomains's doc comment for
// why this exists and where it's populated from.
type domainDetector struct {
	forceAsDomain map[string]bool
}

// lastNLabels returns the trailing n dot-separated labels of s, with s's
// OWN casing preserved, found by counting '.' bytes rather than by
// subtracting byte lengths computed from a lowercased copy of s.
//
// That distinction matters: strings.ToLower does not preserve UTF-8
// byte length for every rune ("Ⱦ" is 2 bytes; its lowercase "ⱦ" is 3),
// so a length taken from a lowercased string is not safe to subtract
// from an offset measured in the original, unlowered string: the two
// "byte length" units silently stop meaning the same thing the moment
// such a rune is involved, which is exactly what produces a
// slice-bounds panic in domainDetector.Detect on input like "ab@Ⱦ.ba".
// Dots are ASCII and case-invariant, so counting them instead never has
// this problem, regardless of what casing changes elsewhere in the
// string.
func lastNLabels(s string, n int) string {
	idx := len(s)
	for range n {
		dot := strings.LastIndexByte(s[:idx], '.')
		if dot == -1 {
			return s
		}
		idx = dot
	}
	return s[idx+1:]
}

// domainLabelUnicodeRe is deliberately greedy across every dot-separated label
// ("bytes.length" wouldn't work otherwise), which means a real domain
// glued directly (no separator) to a non-TLD dotted suffix, e.g.
// "widgetcorp-fixture.com.hosts-crtsh.txt", a domain-derived output
// filename, a genuinely common pattern in pentest tooling, becomes ONE
// match spanning the whole thing. Validation then correctly rejects the
// whole span (".txt" isn't a real TLD), and since RE2 doesn't backtrack,
// the real domain prefix ("widgetcorp-fixture.com" alone, which WOULD
// validate on its own) needs its own chance explicitly: retry with
// progressively shorter prefixes (dropping the last dot-separated label
// each time) until one validates or nothing's left. The detection span
// then ends wherever the shortest valid prefix does, leaving the
// non-domain trailing text (".hosts-crtsh.txt") as literal.
func (d domainDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, cand := range findDomainCandidates(text) {
		// Validate against Clean (invisible/format characters stripped)
		// -- see domainCandidate's doc comment for why: domainReplacement
		// does its own dot-splitting/suffix lookup, which an embedded
		// invisible character breaks the same way an ASCII-only
		// regex truncates on one.
		//
		// Lowercased before it ever becomes a tokenstore key, so
		// "Example.COM" and "example.com" dedupe to one token instead of
		// minting two -- deliberate, same canonical-form tradeoff as
		// macDetector and intlPhoneDetector. Detokenize therefore restores
		// this domain's original case as lowercase, not necessarily
		// byte-identical to however it was written; harmless, since DNS
		// names are case-insensitive by spec (RFC 4343).
		lower := strings.ToLower(cand.Clean)

		if isOwnDomainToken(lower) {
			continue
		}

		// candidate stays in cand.Clean's OWN casing throughout --
		// shortened here by dot position (ASCII, case-invariant), never
		// by a length taken from a lowercased copy. See lastNLabels'
		// doc comment for why mixing the two is unsafe: strings.ToLower
		// does not preserve UTF-8 byte length for every rune, so a
		// length measured after lowercasing cannot be trusted as an
		// offset into the original string's own byte space. trial is
		// lowercased fresh each iteration purely for the validation
		// calls below, which need lowercase input but never hand back
		// anything this loop measures the length of.
		candidate := cand.Clean
		var repl domainReplacementPlan
		var parts domainParts
		var ok bool
		for {
			idx := strings.LastIndexByte(candidate, '.')
			// The end alone is looked at first: a long dotted run has as
			// many ends as dots, and looking at all of it for each would
			// take time in the square of its length.
			if tld := strings.ToLower(candidate[idx+1:]); knownTLDs[tld] || tld == "arpa" {
				if !isReservedDomain(strings.ToLower(lastNLabels(candidate, 3))) {
					if repl, parts, ok = domainReplacement(strings.ToLower(candidate)); ok {
						break
					}
				}
			}
			if idx == -1 {
				break // nothing shorter left to try
			}
			candidate = candidate[:idx]
		}

		if ok {
			// Map back to the ORIGINAL text for both the redaction span
			// and what's actually stored as the token's real value, so
			// an invisible/format character that was part of the real
			// domain (rather than an artifact this detector is looking
			// past) is never silently dropped from what a later
			// detokenize restores -- see domainCandidate's doc comment.
			matchStart := cand.ToOrig(0)
			end := cand.ToOrig(len(candidate)) // may be shorter than the whole candidate; see doc comment above
			labelCount := strings.Count(repl.registrable, ".") + 1
			registrableOrigCase := lastNLabels(candidate, labelCount)
			registrable := strings.ToLower(text[cand.ToOrig(len(candidate)-len(registrableOrigCase)):end])
			if name, ok := strings.CutSuffix(strings.ToLower(candidate), "."+parts.suffix); ok && isDottedQuad(lastNLabels(name, 4)) {
				continue // "10.1.2.3.sh", "portal.10.1.2.3.sh": a file named after an address, which ipv4Detector replaces
			}
			if !d.forceAsDomain[registrable] && looksLikeBareFilename(text, matchStart, end, parts) {
				continue
			}
			member := cand.JoinedAfter && !d.forceAsDomain[registrable] && isMemberBeforeUnderscore(candidate, parts.suffix)
			if shorter := candidate[:strings.LastIndexByte(candidate, '.')]; member {
				if _, _, ok := domainReplacement(strings.ToLower(shorter)); ok {
					continue // "portal.acme.com.si_x": the host is found without the ".si"
				}
			}
			if !d.forceAsDomain[registrable] && looksLikeMethodCall(text, matchStart, cand.ToOrig(len(cand.Clean)), parts.suffix) {
				continue
			}
			if !d.forceAsDomain[registrable] && isCodeObjectAccess(strings.ToLower(candidate)) {
				continue
			}
			if !d.forceAsDomain[registrable] && isNamespace(text, matchStart, cand.ToOrig(len(cand.Clean)), cand.Clean) && !isCommonHost(cand.Clean, parts.suffix) {
				continue
			}
			if internalTLDs[parts.suffix] && !d.forceAsDomain[registrable] && isPackageName(text, matchStart, parts) {
				continue
			}
			// An address in front of a domain shows a host name, also in a
			// path: "/loot/10.20.30.40.acme.com/". A file named after an
			// address keeps the rest of its name: "10.20.30.40.report.sh".
			inPath := isPathSegmentPosition(text, matchStart)
			if addressInFrontRe.MatchString(parts.subdomainPrefix) {
				bare := parts
				bare.subdomainPrefix = ""
				inPath = hostDottedIPRe.MatchString(parts.subdomainPrefix) && !companyTLDs[parts.suffix] &&
					!d.forceAsDomain[registrable] && looksLikeBareFilename(text, matchStart, end, bare)
			}
			cased := ""
			if !d.forceAsDomain[registrable] {
				cased = casedCodeName(text[matchStart:end], registrable, parts.suffix)
			}
			out = append(out, withTenant(withHostIP(Detection{
				Start: matchStart, End: end, cased: cased,
				Lookups:           []lookup{{Real: registrable, Type: tokenstore.EntityDomain}},
				Format:            func(tokens []string) string { return repl.format(tokens[0]) },
				PreserveIfUnknown: inPath || !d.forceAsDomain[registrable] && looksLikeCodeMember(text, matchStart, end) || member,
			}, parts.subdomainPrefix), parts))
			continue
		}

		if det, found := domainInFileName(text, cand); found {
			out = append(out, det)
			continue
		}

		// Fallback, checked only once the above has already failed to
		// validate anything: an operator-declared domain (rules.json
		// IsDomain) whose TLD isn't a recognized public suffix at all --
		// an internal AD forest name, a purely-internal naming scheme
		// like "fileserver.corp-ad". domainReplacement's public-suffix-
		// based splitting never validates these on its own, so this
		// never changes behavior for anything the normal path already
		// handles; it only adds coverage for what it can't.
		matchStart, matchEnd := cand.ToOrig(0), cand.ToOrig(len(cand.Clean))
		if registrable, forced := forcedDomainSuffix(lower, d.forceAsDomain); forced {
			prefix := lower[:len(lower)-len(registrable)]
			out = append(out, withHostIP(Detection{
				Start: matchStart, End: matchEnd,
				Lookups: []lookup{{Real: registrable, Type: tokenstore.EntityDomain}},
				Format: func(tokens []string) string {
					if !ownDomainTokenLabelRe.MatchString(tokens[0]) {
						// Same foreign-token safety net as
						// domainReplacementPlan.format -- see its doc
						// comment.
						return tokens[0]
					}
					return prefix + tokens[0]
				},
				PreserveIfUnknown: isPathSegmentPosition(text, matchStart),
			}, prefix))
		}
	}
	return out, nil
}

// domainInFileName finds the domain a file is named after with a "-" behind
// it: "acmebank.com-backup.sql". It counts only if the domain is known.
func domainInFileName(text string, cand domainCandidate) (Detection, bool) {
	for from := 0; ; {
		i := strings.IndexByte(cand.Clean[from:], '-')
		if i < 0 {
			return Detection{}, false
		}
		host := cand.Clean[:from+i]
		from += i + 1
		dot := strings.LastIndexByte(host, '.')
		if dot < 0 || !knownTLDs[strings.ToLower(host[dot+1:])] || isReservedDomain(strings.ToLower(lastNLabels(host, 3))) {
			continue
		}
		repl, _, ok := domainReplacement(strings.ToLower(host))
		if !ok {
			continue
		}
		name := lastNLabels(host, strings.Count(repl.registrable, ".")+1)
		if at := len(host) - len(name); at > 1 && isDigitByte(name[0]) && isDigitByte(host[at-2]) {
			continue // a version: "go1.999testmod.linux-arm"
		}
		start, end := cand.ToOrig(0), cand.ToOrig(len(host))
		return Detection{
			Start: start, End: end,
			Lookups:           []lookup{{Real: strings.ToLower(text[cand.ToOrig(len(host)-len(name)):end]), Type: tokenstore.EntityDomain}},
			Format:            func(tokens []string) string { return repl.format(tokens[0]) },
			PreserveIfUnknown: true,
		}, true
	}
}

func isDottedQuad(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is4()
}

// Host names often carry an IPv4 address in a subdomain label: EC2's
// "ip-10-20-30-40.ec2.internal", "10-20-30-40.acme.com", the wildcard
// DNS services' "grafana.10.20.30.40.nip.io". The domain detector keeps
// subdomain labels as they are, and its detection covers the whole host,
// so the IPv4 detector's match inside it lost the overlap and the address
// went out. hostDashedIPRe and hostDottedIPRe find one in a subdomain
// prefix (which always ends in "."); withHostIP replaces it there.
var (
	hostDashedIPRe = regexp.MustCompile(`(?:^|[.\-])(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})[.\-]`)
	hostDottedIPRe = regexp.MustCompile(`(?:^|[.\-])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\.`)
)

// addressInFrontRe is an address right in front of the domain.
var addressInFrontRe = regexp.MustCompile(`(?:^|[.\-])\d{1,3}(?:\.\d{1,3}\.\d{1,3}\.|-\d{1,3}-\d{1,3}-)\d{1,3}\.$`)

// withHostIP adds to a domain detection the IPv4 network of an address
// written in its subdomain prefix, and formats that address the way the
// IPv4 detector would ("198.18.0.40"), with dashes when the host wrote
// it with dashes ("198-18-0-40"). The domain stays the first lookup, as
// PreserveIfUnknown expects. A prefix with no address, or one in a range
// the IPv4 detector also leaves alone, returns det unchanged.
func withHostIP(det Detection, prefix string) Detection {
	if prefix == "" || !strings.ContainsAny(prefix, "0123456789") {
		return det
	}
	dashed := true
	m := hostDashedIPRe.FindStringSubmatch(prefix)
	if m == nil {
		dashed = false
		if m = hostDottedIPRe.FindStringSubmatch(prefix); m == nil {
			return det
		}
	}
	written := m[1]
	addr, err := netip.ParseAddr(strings.ReplaceAll(written, "-", "."))
	if err != nil || !addr.Is4() || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
		return det
	}
	b := addr.As4()
	networkKey := fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2])
	hostOctet := fmt.Sprintf("%d", b[3])
	format := det.Format
	n := len(det.Lookups)
	det.hostIP = &hostIP{without: det, network: networkKey, hostOctet: hostOctet, written: written, dashed: dashed}
	// Full slice expression: without's Lookups must not see the addition.
	det.Lookups = append(det.Lookups[:n:n], lookup{Real: networkKey, Type: tokenstore.EntityIPNetwork})
	det.Format = func(tokens []string) string {
		out := format(tokens[:n])
		placeholder := hostIPPlaceholder(tokens[n], hostOctet, dashed)
		// The prefix is kept verbatim at the start of the host, after
		// an email's "@"; if it was dropped (see subdomainLeaksOrgName),
		// there is nothing to do.
		at := strings.LastIndexByte(out, '@') + 1
		return out[:at] + strings.Replace(out[at:], written, placeholder, 1)
	}
	return det
}

// hostIP describes the address withHostIP found in a detection's host.
type hostIP struct {
	without   Detection // the detection as it is with the address left alone
	network   string    // "10.20.30"
	hostOctet string
	written   string // the address as the host writes it
	dashed    bool
}

func hostIPPlaceholder(token, hostOctet string, dashed bool) string {
	placeholder := token + "." + hostOctet
	if dashed {
		placeholder = strings.ReplaceAll(placeholder, ".", "-")
	}
	return placeholder
}

// alone returns a detection for just the address inside d's host, for a
// host whose domain is on the allow list.
func (h *hostIP) alone(d Detection, text string) (Detection, bool) {
	whole := text[d.Start:d.End]
	at := strings.LastIndexByte(whole, '@') + 1
	i := strings.Index(whole[at:], h.written)
	if i < 0 {
		return Detection{}, false
	}
	start := d.Start + at + i
	det := simpleDetection(start, start+len(h.written), h.network, tokenstore.EntityIPNetwork)
	det.Format = func(tokens []string) string {
		return hostIPPlaceholder(tokens[0], h.hostOctet, h.dashed)
	}
	return det, true
}

// forcedDomainSuffix reports whether lower IS, or ends with a "."
// followed by, one of forceAsDomain's entries, the same subdomain-
// respecting boundary wellknown.go's compileAllowPatterns already uses
// ("(.*\.)?" + the domain, anchored), just as a direct string check
// instead of a compiled regex per entry, since forceAsDomain is
// typically tiny (an engagement's own handful of client domains).
func forcedDomainSuffix(lower string, forceAsDomain map[string]bool) (registrable string, ok bool) {
	for d := range forceAsDomain {
		if lower == d || strings.HasSuffix(lower, "."+d) {
			return d, true
		}
	}
	return "", false
}

// isPathSegmentPosition reports whether a match starting at start sits
// right after a "/" that is NOT the "//" before a host, i.e. it's
// somewhere in a URL's path, not its host. "https://example.com" and a
// protocol-relative "//example.com" put the host directly after "//",
// which also ends in "/", so those are excluded (see doubleSlashBefore);
// a doubled slash inside a path ("src//x.com") is still a path. A bare
// mention with nothing before it, or one preceded by whitespace/quote/
// "="/"?"/"&" (a query-parameter value; see PreserveIfUnknown's doc
// comment for why that's treated as more likely a real embedded target),
// is not a path position either.
func isPathSegmentPosition(text string, start int) bool {
	if start == 0 || text[start-1] != '/' {
		return false
	}
	s := doubleSlashBefore(text[:start])
	return s == noDoubleSlash || s == inPath
}

// The kinds of "//" doubleSlashBefore tells apart.
const (
	noDoubleSlash = iota
	afterScheme   // "https://", "ssh://": a host follows
	atWordStart   // "//host/x" at the start of a word: a protocol-relative URL, or a comment
	inPath        // "src//README.md", "$DIR//deploy.sh": a doubled slash inside a path
)

// doubleSlashBefore reports what the "//" that before ends with, if any,
// belongs to. Only a scheme makes it a host for sure; inside a path it is
// still a path ("/opt/app//deploy.sh" must keep its filename).
func doubleSlashBefore(before string) int {
	if !strings.HasSuffix(before, "//") {
		return noDoubleSlash
	}
	rest := before[:len(before)-2]
	if rest == "" {
		return atWordStart
	}
	r, _ := utf8.DecodeLastRuneInString(rest)
	switch {
	case r == ':', r == '@': // "scott/tiger@//db01.acme.com:1521/ORCL" has no scheme
		return afterScheme
	case unicode.IsSpace(r) || strings.ContainsRune("\"'`(<[{=,;", r):
		return atWordStart
	default:
		return inPath
	}
}

// domainReplacementPlan carries what's needed to reconstruct a
// structure-preserving domain from a resolved org-token: the
// registrable domain to use as the tokenstore key, and a format
// function that combines a token with the (possibly leak-checked-away)
// subdomain prefix and the real, preserved suffix.
type domainReplacementPlan struct {
	registrable string
	format      func(token string) string
}

// domainReplacement runs a lowercased FQDN through the public-suffix
// split and decides how to reconstruct it: preserving subdomain labels
// and the real suffix when safe, or collapsing to just the org-token
// plus real suffix when a subdomain label would leak a fragment of the
// org's own name (see subdomainLeaksOrgName). ok is false when fqdn has
// no recognized registrable domain at all, in which case the caller
// should leave the text untouched.
func domainReplacement(fqdn string) (domainReplacementPlan, domainParts, bool) {
	parts, ok := splitTenantSubdomainSaaS(fqdn)
	if !ok {
		parts, ok = splitDomain(fqdn)
	}
	if !ok {
		return domainReplacementPlan{}, domainParts{}, false
	}

	prefix := parts.subdomainPrefix
	registrable := parts.registrable
	if subdomainLeaksOrgName(prefix, parts.orgLabel) {
		// The whole host becomes the token's real value, not just the
		// registrable domain: dropping the labels from the output while
		// the token stood for the registrable domain alone restored
		// "target-admin.target-corp.com" as "target-corp.com", a
		// different host. The callers count labels from registrable, so
		// they take the whole host from the text.
		registrable = prefix + registrable
		prefix = ""
	}
	suffix := parts.suffix

	return domainReplacementPlan{
		registrable: registrable,
		format: func(token string) string {
			if !ownDomainTokenLabelRe.MatchString(token) {
				// The store already had a token for this registrable
				// domain under a DIFFERENT entity type -- e.g. an
				// operator's block-list rule already claimed the same
				// bare string elsewhere in the text (GetOrCreateToken
				// is keyed by real value alone, not by entity type, so
				// it returns whatever token already exists regardless
				// of who's asking). Wrapping a foreign, already-opaque
				// token with this domain's own subdomain-prefix/
				// real-suffix template would corrupt it (e.g. gluing
				// an extra ".do" onto a block-list token). Use it as
				// the caller's caller already prepared it -- opaque,
				// as-is -- rather than wrapping it. The subdomain labels
				// are kept in front, though: the token stands for the
				// registrable domain alone, so dropping them would
				// restore "mail.acme.com" as "acme.com", a different host.
				return prefix + token
			}
			return prefix + token + "." + suffix
		},
	}, parts, true
}

// anchoredDomainRe is domainLabelUnicodeRe's own label grammar, anchored to the
// WHOLE string instead of hunting for a domain-shaped substring inside
// larger text. domainReplacement/splitDomain only ever split on dots and
// check suffix membership; they never validate that what's between the
// dots is even a syntactically legal hostname label, because every
// existing caller already filtered through domainLabelUnicodeRe's character class
// first. DomainRegistrablePart is called directly on arbitrary
// operator-supplied text (a rules.json value, a CLI argument), which
// hasn't been through that filter, so domainReplacement happily
// "succeeds" on "https://widgetcorp-fixture.do" and
// "admin@widgetcorp-fixture.do", treating "https://widgetcorp-fixture"/
// "admin@widgetcorp-fixture" as the org label, and reports each as its
// OWN bare registrable domain. That's not just cosmetically wrong: it
// would silently exclude a value like that from the ordinary block list
// (see rules.Compiled.ForcedDomains) while the "registrable" it computed
// never matches anything the real domain detector would ever extract
// (which correctly finds just "widgetcorp-fixture.do"), leaving the entry completely
// inert -- a real redaction gap, not just a wrong CLI message.
var anchoredDomainRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$`)

// LooksLikeHostname reports whether value is syntactically a standalone
// hostname: dot-separated labels, nothing else (no scheme, no "@", no
// path), using the exact same grammar domainLabelUnicodeRe itself requires to ever
// match this text in real prose in the first place. Deliberately does
// NOT require the final label to be a recognized public suffix: an
// internal-only name (an Active Directory forest like "corp.internal",
// a purely-internal naming scheme) is never going to be on a public
// suffix list, but an operator who explicitly marks it IsDomain in
// rules.json is the actual authority on their own engagement's naming.
// See rules.Compiled.ForcedDomains and forcedDomainSuffix, the
// fallback path in domainDetector.Detect that this authorizes.
func LooksLikeHostname(value string) bool {
	return anchoredDomainRe.MatchString(strings.ToLower(value))
}

// DomainRegistrablePart reports the registrable (base) domain this tool's
// own domain detector would recognize within value, and whether value IS
// exactly that bare registrable domain (no subdomain, no "www." prefix).
// ok is false when value isn't a syntactically clean, standalone hostname
// at all -- a URL, an email address, an arbitrary string like a company
// name, or an RFC-reserved example domain (see isReservedDomain) all
// report ok == false, never a wrong answer.
//
// Exported for internal/rules and the CLI: a rules.json block entry an
// operator has explicitly marked as a domain (see rules.Entry.IsDomain)
// needs this to find its actual registrable part for forced domain-token
// treatment (DefaultCategorizedDetectorsWithForcedDomains), and to warn
// when what they marked isn't the bare form.
func DomainRegistrablePart(value string) (registrable string, isBare bool, ok bool) {
	lower := strings.ToLower(value)
	if !anchoredDomainRe.MatchString(lower) {
		return "", false, false
	}
	if isReservedDomain(lower) {
		return "", false, false
	}
	repl, _, ok := domainReplacement(lower)
	if !ok {
		return "", false, false
	}
	return repl.registrable, repl.registrable == lower, true
}

// filenameCollisionTLDs are real, delegated TLDs that also happen to be
// extremely common source-file/binary/doc-file extensions or
// object-attribute names: "<name>.<ext>" is shape-identical to a bare
// registrable domain under the corresponding ccTLD/gTLD. Unlike
// ".properties"/".name" (excluded outright; see tlds.go), every TLD in
// this set does see genuine real-world domain use, so instead of a
// blanket exclusion each one asks for one extra piece of positional
// evidence before being treated as a filename; see
// looksLikeBareFilename. A real domain still tokenizes correctly given
// any of the usual context (subdomain, "www.", a URL scheme, a trailing
// "/", a port, or a "?" not followed by a query parameter).
//
//   - md, sh: Moldova/Saint Helena ccTLDs vs. Markdown files and shell
//     scripts ("CLAUDE.md", "catalina.sh"), which collide constantly with a
//     Claude Code session's own working files and a target's startup
//     scripts.
//   - style: a 2012+ new-gTLD vs. object/DOM/CSS attribute access
//     ("el.style.color") or a report-generation script's own source
//     (python-docx's "table.style").
//   - do: Dominican Republic's ccTLD vs. Apache Struts' action-mapping
//     URL extension ("Login.do", "Logout.do"), extremely common in
//     older enterprise Java web apps.
//   - so: Somalia's ccTLD vs. shared-object binaries ("libssl.so",
//     "libcrypto.so"), near-constant in binary exploitation / reverse
//     engineering findings.
//   - pl: Poland's ccTLD vs. Perl scripts ("exploit.pl"), common in
//     security tooling and PoC scripts.
//   - cc: Cocos Islands' ccTLD vs. C++ source files ("main.cc").
//   - rs: Serbia's ccTLD vs. Rust source files ("main.rs").
//   - ai: Anguilla's ccTLD vs. Adobe Illustrator files ("logo.ai",
//     "banner.ai"), common in phishing-simulation and report assets.
//   - mov: an Apple-operated gTLD vs. QuickTime video files
//     ("exploit.mov"), a common proof-of-concept recording format.
//   - in: India's ccTLD vs. classic autotools input files
//     ("configure.in").
//   - gs: South Georgia's ccTLD vs. Google Apps Script source
//     ("Code.gs").
//   - py: Paraguay's ccTLD vs. Python source files ("exploit.py",
//     "server.py"), as common in security tooling and PoC references as
//     any extension already in this set, maybe more so.
//   - cab: a 2014 new-gTLD (taxi firms) vs. Windows cabinet files, the
//     form Windows updates and language packs ship in ("en.cab",
//     "kb5005565-x64.cab"); seen by the dozen in real sessions.
//   - pm: Saint Pierre and Miquelon's ccTLD vs. Perl modules
//     ("Shell.pm"), which would come back in small letters.
var filenameCollisionTLDs = map[string]bool{
	"md": true, "sh": true, "style": true, "do": true,
	"so": true, "pl": true, "cc": true, "rs": true, "ai": true, "mov": true,
	"in": true, "gs": true, "py": true, "cab": true, "pm": true,
}

// looksLikeBareFilename reports whether a domain candidate whose suffix is
// in filenameCollisionTLDs is more likely a plain filename mention than a
// real domain: no subdomain, no URL scheme/"www." prefix, and nothing
// URL-shaped (a path, port, or query string) immediately following. A
// filename reference essentially never carries any of those; a domain
// mentioned in running prose usually carries at least one; real .sh/.md
// domains (e.g. "https://crt.sh/?q=...") still pass through untouched by
// this check and get redacted normally. Every other TLD is unaffected.
func looksLikeBareFilename(text string, start, end int, parts domainParts) bool {
	if !filenameCollisionTLDs[parts.suffix] {
		return false
	}
	if parts.subdomainPrefix != "" {
		return false
	}
	// After a scheme's "://" it is a host, whatever the scheme ("ssh://",
	// "ldap://"). A "//" at the start of a word ("//clientbank.md/login",
	// a protocol-relative URL) is not a path, so the checks below decide.
	if doubleSlashBefore(text[:start]) == afterScheme || strings.EqualFold(text[max(0, start-4):start], "www.") {
		return false
	}
	// Right after a single "/" it is a path segment ("/app/Login.do?x="),
	// not a host, whatever follows it.
	if isPathSegmentPosition(text, start) {
		return true
	}
	if end < len(text) {
		switch text[end] {
		case '/':
			return agentDocs[text[start:end]]
		case ':':
			if companyTLDs[parts.suffix] && !buildInputNames[strings.ToLower(text[start:end])] {
				return grepLineRe.MatchString(text[end+1:])
			}
			return looksLikeFileColon(text[end+1:])
		case '?':
			return !companyTLDs[parts.suffix] && queryParamRe.MatchString(text[end+1:])
		}
	}
	return true
}

// isMemberBeforeUnderscore reports whether host, with a "_" right after it,
// may be code as well: "self.org_id", "config.dev_mode". ".com" and
// two-part endings are no names of members, but for those of the objects
// here ("serial.com_port").
func isMemberBeforeUnderscore(host, suffix string) bool {
	if strings.Contains(suffix, ".") {
		return false
	}
	first, _, _ := strings.Cut(strings.ToLower(host), ".")
	return suffix != "com" || codeObjects[first]
}

var codeObjects = map[string]bool{"this": true, "self": true, "cls": true, "obj": true, "ser": true, "serial": true, "cfg": true,
	"conf": true, "config": true, "args": true, "opts": true, "options": true, "params": true, "settings": true}

// agentDocs are the files coding agents and their prompts talk about all
// the time, also with a "/" after them ("AGENTS.md/skill instructions").
var agentDocs = map[string]bool{"AGENTS.md": true, "CLAUDE.md": true, "GEMINI.md": true, "SKILL.md": true, "README.md": true}

// companyTLDs are the filenameCollisionTLDs far more often a company's
// domain than a file, once something follows the name: tools print
// "acme.in: 10.1.2.3" and "acme.ai: up" for a host. The others stay
// files there, as compilers, linkers and "file" print them ("main.cc: In
// function", "libssl.so: cannot open", "deploy.sh: line 3").
var companyTLDs = map[string]bool{"in": true, "ai": true}

// buildInputNames are the autotools inputs "<name>.in" that show up in
// build output with a ":" after them.
var buildInputNames = map[string]bool{"configure.in": true, "makefile.in": true, "manifest.in": true, "config.in": true}

// queryParamRe matches the start of a query string, "name=". A host is
// not written "acme.do?q=1" without a scheme or a "/" first; a Struts
// action is ("UsernameCheck.do?username=").
var queryParamRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]]*=`)

// grepLineRe matches the "12:" that grep -n prints after a file name.
var grepLineRe = regexp.MustCompile(`^\d+:`)

// looksLikeFileColon reports whether what follows "name.ext:" reads as
// a file name, not a port: grep -n output ("notes.md:12:") or a label
// ("For Login.do: GET"). A port is digits not followed by another ":".
func looksLikeFileColon(after string) bool {
	if after == "" || after[0] == ' ' || after[0] == '\t' || after[0] == '\n' || after[0] == '\r' {
		return true
	}
	return grepLineRe.MatchString(after)
}

// looksLikeMethodCall reports whether the domain candidate spanning
// [start, end), with public suffix suffix, is really a call expression
// in code: immediately followed by "(" ("datetime.datetime.now()",
// "subprocess.run([...])", "OpenVPNPacket.build({"). The new-gTLD
// program made hundreds of ordinary words real TLDs (.now, .run,
// .group, .build, .app, ...), so "obj.method(" is syntactically a
// domain, and tokenizing it broke scripts the model wrote.
//
// The "(" alone is not enough: tools do print a real hostname right
// before one ("Connecting to db01.example.com(10.0.0.5)"), and a client
// domain on a word gTLD ("acme.app(beta)") looks exactly like
// "obj.app(". So the TLD must also be one of methodNameTLDs, words that
// are far more often a method than a company's domain. An explicit
// "scheme://" or "www." still wins, and so does an operator's own
// `rules block --domain` entry (checked by the caller). Attribute access
// without a call ("config.live", "arr.group;") has no "(" and is still
// tokenized; see TestKnownAmbiguity_CcTLDExtensionCollision.
//
// The exemption is then narrowed by what a call chain cannot look like,
// because the first version let "db01.corp.group(10.0.0.5)" through: a
// label with a hyphen or a leading digit is not an identifier, and with
// three or more labels a digit anywhere ("db01.corp.group(") or an IP
// address as the first thing in the parentheses marks a hostname. What
// remains ambiguous is a client domain on one of these few TLDs, written
// with no digits or hyphens directly before "(" ("portal.acme.build(x)"
// against "self.client.build(x)"); `rules block --domain` covers it.
func looksLikeMethodCall(text string, start, end int, suffix string) bool {
	if end >= len(text) || text[end] != '(' {
		return false
	}
	if !methodNameTLDs[suffix] {
		return false
	}
	candidate := strings.ToLower(text[start:end])
	if strings.HasPrefix(candidate, "www.") || strings.HasSuffix(text[:start], "://") {
		return false
	}
	// A call chain is made of identifiers; a hostname often is not.
	labels := strings.Split(candidate, ".")
	hasDigit := false
	for _, label := range labels {
		if label == "" || strings.Contains(label, "-") || (label[0] >= '0' && label[0] <= '9') {
			return false
		}
		hasDigit = hasDigit || strings.ContainsAny(label, "0123456789")
	}
	if len(labels) >= 3 && (hasDigit || startsWithIPv4Re.MatchString(text[end+1:])) {
		return false
	}
	return true
}

// codeObjectNames are names that, as the first of exactly two labels, make
// a candidate an attribute access in code, never a domain: the language's
// own self-reference ("this.email", "self.host") or a browser or
// standard-library object ("window.top", "location.host",
// "performance.now", "datetime.date"). Unlike methodNameTLDs this keys on
// the left side, which no company's domain is named, so it needs no "("
// and costs no client domain on a word TLD. A longer name
// ("location.acme.com", "self.service.acme.io") is left to the usual
// checks, since those words are plausible subdomains.
var codeObjectNames = map[string]bool{
	"this": true, "self": true, "window": true, "document": true,
	"navigator": true, "location": true, "performance": true,
	"datetime": true, "dateutil": true, "urllib": true,
}

// isCodeObjectAccess reports whether candidate (lowercased) is
// "<codeObjectName>.<one label>".
func isCodeObjectAccess(candidate string) bool {
	name, rest, ok := strings.Cut(candidate, ".")
	return ok && codeObjectNames[name] && !strings.Contains(rest, ".") && !commonDomainTLDs[rest]
}

// namespaceRe matches the names of .NET, Java and Android types and
// packages: "System.Net.WebClient", "java.io.File", "org.apache.commons.io".
// A host is not written with these roots and a capitalised part, and
// replacing one breaks more than the reading: it comes back in lower
// case, "system.io.File", which no longer matches the file it stands in.
var namespaceRe = regexp.MustCompile(`^(?:(?:System|Microsoft|Windows)\.[A-Z]\w*(?:\.|$)|(?:javax?|jakarta|androidx?|kotlinx?|scala)\.(?:[a-z]\w*\.)*[A-Z]\w*(?:\.|$)|org\.(?:apache|springframework|junit)\.[a-z]\w*(?:\.|$)|com\.google\.common\.)`)

// isNamespace reports whether the dotted name text[start:end] is one of
// those. A URL's or an email's host, or one with a port, is a host.
func isNamespace(text string, start, end int, name string) bool {
	if !namespaceRe.MatchString(name) {
		return false
	}
	if doubleSlashBefore(text[:start]) == afterScheme || start > 0 && text[start-1] == '@' {
		return false
	}
	rest := text[end:]
	return len(rest) < 2 || rest[0] != ':' || rest[1] < '0' || rest[1] > '9'
}

// isCommonHost reports whether a name that isNamespace accepts is a host
// after all: "System.Acmebank.com" ends in a common ending in lower case,
// where a type has a capital. org.apache.commons.io, a package, is none.
func isCommonHost(name, suffix string) bool {
	first, _, _ := strings.Cut(suffix, ".")
	return commonDomainTLDs[first] && strings.HasSuffix(name, "."+suffix) &&
		!strings.HasPrefix(name, "org.") && !strings.HasPrefix(name, "com.")
}

// internalTLDs are the endings of company networks that are also names of
// modules in code.
var internalTLDs = map[string]bool{"corp": true, "lan": true, "intranet": true}

var importLineRe = regexp.MustCompile(`(?:^|\n)[ \t]*(?:import|from|package|using)[ \t]+$`)

// isPackageName reports whether the host found at start is a module's
// name: "reportlab.lib.corp", or the name on an import line.
func isPackageName(text string, start int, parts domainParts) bool {
	return parts.orgLabel == "lib" || importLineRe.MatchString(text[max(0, start-40):start])
}

// looksLikeCodeMember reports whether text[start:end], found as a domain,
// is far more likely a member access in code: a logger's "log.info", a
// lower-case name with a capitalised member ("errors.Is", "p.Internal"),
// or a one-letter object ("r.mu", "e.to"). In ordinary source these made up most of what was replaced. Such a match
// is kept only while its domain is unknown (PreserveIfUnknown): once
// "acme.bank" was seen as a host, "acme.Bank" is replaced too.
//
// Written as a URL or email host, or followed by a path or a port, it is
// a host whatever its spelling. "acme.Com" and "x.ai" stay domains, by
// their suffix.
func looksLikeCodeMember(text string, start, end int) bool {
	if start > 0 && strings.IndexByte("/@", text[start-1]) >= 0 {
		return false
	}
	if rest := text[end:]; rest != "" && (rest[0] == '/' || rest[0] == ':' && len(rest) > 1 && '0' <= rest[1] && rest[1] <= '9') {
		return false
	}
	labels := strings.Split(text[start:end], ".")
	n := len(labels)
	if n < 2 {
		return false
	}
	last, prev := labels[n-1], labels[n-2]
	if last == "" || prev == "" {
		return false
	}
	low := strings.ToLower(last)
	if low == "info" && loggerNames[strings.ToLower(prev)] {
		return true
	}
	if commonDomainTLDs[low] || low == "local" || low == "me" {
		return false
	}
	if n != 2 {
		return false
	}
	if len(prev) == 1 && isASCIILetter(prev[0]) {
		return true
	}
	if 'A' <= last[0] && last[0] <= 'Z' && prev == strings.ToLower(prev) {
		// A two-letter suffix is a country's, and a client's domain can be
		// typed "acme.De"; only the ones that are Go's and C#'s own names.
		return len(last) > 2 || last == "Is" || last == "As" || last == "Id" || last == "To"
	}
	return false
}

var loggerNames = map[string]bool{"log": true, "logger": true, "logging": true, "console": true}

// commonDomainTLDs are suffixes where "<codeObjectName>.<suffix>" is far
// more likely a real site ("performance.com", "location.io") than code.
var commonDomainTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "co": true, "ai": true,
	"app": true, "dev": true, "info": true, "biz": true, "edu": true, "gov": true,
}

// startsWithIPv4Re matches text that opens with a dotted-quad address,
// as in the "(10.0.0.5)" a tool prints after a hostname.
var startsWithIPv4Re = regexp.MustCompile(`^\s*\d{1,3}(?:\.\d{1,3}){3}\b`)

// methodNameTLDs are real TLDs that are also everyday method names in
// Python/JS/Go ("datetime.now()", "date.today()", "subprocess.run()",
// "m.group(1)", "el.click()", "model.fit()", Playwright's
// "page.keyboard.press()"). Deliberately short: words
// a company plausibly registers its domain under (.app, .dev, .store,
// .page, .link, .live, .email, ...) stay out, since missing one of those
// would leak a client domain, while a stray token in code is recoverable.
var methodNameTLDs = map[string]bool{
	"now": true, "today": true, "run": true, "build": true, "group": true,
	"show": true, "watch": true, "fit": true, "click": true, "help": true,
	"press": true,
}

// --- IPv4 ----------------------------------------------------------------

// ansiIPv4Re is an address directly after a terminal color code.
var ansiIPv4Re = regexp.MustCompile(`\x1b\[[0-9;]*m((?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3})\b`)

// ipv4SchemeRe is an address with the next URL right behind it.
var ipv4SchemeRe = regexp.MustCompile(`\b((?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3})(?:` + urlSchemes + `)://`)

var ipv4Re = regexp.MustCompile(`\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}\b`)

// ipv4Detector's redactVersions turns off the version exception (see
// isVersionNumber): set when allowlist.version_numbers is disabled.
type ipv4Detector struct {
	redactVersions bool
}

func (d ipv4Detector) Detect(text string) ([]Detection, error) {
	var out []Detection
	locs := ipv4Re.FindAllStringIndex(text, -1)
	if strings.Contains(text, "\x1b[") {
		// "\x1b[31m10.0.0.5": the "m" ending a terminal color code is a
		// word character, so ipv4Re's \b does not see the address.
		for _, m := range ansiIPv4Re.FindAllStringSubmatchIndex(text, -1) {
			locs = append(locs, []int{m[2], m[3]})
		}
	}
	if strings.Contains(text, "://") {
		// "http://10.4.5.6http://10.4.5.7": no boundary before the second.
		for _, m := range ipv4SchemeRe.FindAllStringSubmatchIndex(text, -1) {
			locs = append(locs, []int{m[2], m[3]})
		}
	}
	var run dottedRun
	for _, loc := range locs {
		val := text[loc[0]:loc[1]]
		addr, err := netip.ParseAddr(val)
		if err != nil {
			continue // shouldn't happen given the regex, but never trust a match blindly
		}
		if tokenstore.IsIPv4PlaceholderAddr(addr) {
			continue // already a token, or in a range tokens are minted from
		}
		if isReservedIP(addr) {
			continue // loopback, 0.0.0.0/8, or an RFC 5737 documentation range
		}
		if run.around(text, loc[0], loc[1]); run.isOID(text) {
			continue // part of an SNMP OID ("1.3.6.1.4.1.311"), not an address
		}
		if run.start < loc[0] && run.start > 0 && text[run.start-1] == '_' {
			continue // "_10.1.2.3.4.5": \b passed over the "10", so the match starts at the second number
		}
		if !d.redactVersions && browserRe.MatchString(text[max(0, loc[0]-20):loc[0]]) {
			continue // "Chrome/118.0.0.0"
		}

		// Tokenize the /24 network (first three octets), preserve the
		// host octet: two real addresses in the same /24 (e.g.
		// "203.0.113.24" and "203.0.113.22") get the SAME fake network
		// with only the last octet differing, so Claude can still see
		// they're neighbors, the same way subdomain labels stay visible
		// under a tokenized org domain.
		b := addr.As4()
		networkKey := fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2])
		hostOctet := fmt.Sprintf("%d", b[3])

		out = append(out, Detection{
			Start: loc[0], End: loc[1],
			Lookups: []lookup{{Real: networkKey, Type: tokenstore.EntityIPNetwork}},
			Format:  func(tokens []string) string { return tokens[0] + "." + hostOctet },
			// "version 10.3.6.0", "<= 11.2.0.4", "2.3.15.1-RELEASE": kept
			// readable unless its network is already a real one.
			PreserveIfUnknown: !d.redactVersions && isVersionNumber(text, loc[0], loc[1]),
		})
	}
	out = append(out, d.joinedAddresses(text)...)
	if strings.Contains(text, ".3.6.1.2.1.") {
		for _, m := range oidTableRe.FindAllStringSubmatchIndex(text, -1) {
			for g := 2; g < len(m); g += 2 {
				if m[g] < 0 {
					continue
				}
				addr, err := netip.ParseAddr(text[m[g]:m[g+1]])
				if err != nil || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
					continue
				}
				b := addr.As4()
				hostOctet := fmt.Sprintf("%d", b[3])
				out = append(out, Detection{
					Start: m[g], End: m[g+1],
					Lookups: []lookup{{Real: fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2]), Type: tokenstore.EntityIPNetwork}},
					Format:  func(tokens []string) string { return tokens[0] + "." + hostOctet },
				})
			}
		}
	}
	if strings.Contains(text, ".*") {
		for _, m := range ipv4WildcardRe.FindAllStringSubmatchIndex(text, -1) {
			if m[2] > 0 && strings.IndexByte("=~^@<>!", text[m[2]-1]) >= 0 {
				continue // a version pin ("requests==2.31.0.*"), not a range
			}
			if m[1] < len(text) && text[m[1]] == '*' {
				continue // the end of bold text ("**Fixed in 3.3.4.**")
			}
			addr, err := netip.ParseAddr(text[m[2]:m[3]] + ".1")
			if err != nil || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
				continue
			}
			out = append(out, Detection{
				Start: m[2], End: m[3],
				Lookups: []lookup{{Real: text[m[2]:m[3]], Type: tokenstore.EntityIPNetwork}},
				// Same exception as an address: "1.2.3.*" in a version pin.
				PreserveIfUnknown: !d.redactVersions && isVersionNumber(text, m[2], m[1]),
			})
		}
	}
	out = append(out, ipv4Forms(text)...)
	out = append(out, underscoreDetections(text)...)
	out = append(out, reverseZoneDetections(text)...)
	for _, m := range cloudHostIPRe.FindAllStringSubmatchIndex(text, -1) {
		addr, err := netip.ParseAddr(strings.ReplaceAll(text[m[2]:m[3]], "-", "."))
		if err != nil || !addr.Is4() || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
			continue
		}
		b := addr.As4()
		hostOctet := fmt.Sprintf("%d", b[3])
		out = append(out, Detection{
			Start: m[2], End: m[3],
			Lookups: []lookup{{Real: fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2]), Type: tokenstore.EntityIPNetwork}},
			Format: func(tokens []string) string {
				return strings.ReplaceAll(tokens[0], ".", "-") + "-" + hostOctet
			},
		})
	}
	return out, nil
}

// joinedIPv4Re is an address, or a /24 as a wildcard, whatever stands
// around it; joinedAddresses looks at that.
var joinedIPv4Re = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){2})\.(\d{1,3}|\*)`)

// joinedAddresses finds the addresses joined to a "_", as tools name
// their output files: "nmap_10.1.2.3.xml", "10.1.2.3_scan.txt",
// "nmap_10.1.2.*". "_" is a word character, so ipv4Re's \b does not see
// them. A package or version named the same way ("foo_1.2.3.4_amd64.deb",
// "version_10.3.6.0") stays readable unless its network is a known one.
func (d ipv4Detector) joinedAddresses(text string) (out []Detection) {
	if !strings.Contains(text, "_") {
		return nil
	}
	for _, m := range joinedIPv4Re.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		wildcard := text[end-1] == '*'
		before, after := byte(0), byte(0)
		if start > 0 {
			before = text[start-1]
		}
		if end < len(text) {
			after = text[end]
		}
		if before != '_' && (after != '_' || wildcard) {
			continue // ipv4Re and ipv4WildcardRe see these
		}
		if before == '.' || isAlnumByte(before) || !wildcard && isAlnumByte(after) {
			continue // part of a longer number or name: "S15.10.2.13_A1"
		}
		if after == '.' && end+1 < len(text) && '0' <= text[end+1] && text[end+1] <= '9' && (wildcard || !isPortSuffix(text[end+1:])) {
			continue // "nmap_10.1.2.3.4.5"
		}
		network, host := text[m[2]:m[3]], text[m[4]:m[5]]
		lookup4 := network + "." + host
		if wildcard {
			lookup4 = network + ".1"
		}
		addr, err := netip.ParseAddr(lookup4)
		if err != nil || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
			continue
		}
		out = append(out, Detection{
			Start: start, End: end,
			Lookups:           []lookup{{Real: network, Type: tokenstore.EntityIPNetwork}},
			Format:            func(tokens []string) string { return tokens[0] + "." + host },
			PreserveIfUnknown: !d.redactVersions && isJoinedVersion(text, start, end),
		})
	}
	return out
}

// commonPorts are the ports up to 255 that turn up in scan file names; a
// number that small could also be part of a longer version.
var commonPorts = map[int]bool{21: true, 22: true, 23: true, 25: true, 53: true, 80: true, 88: true, 110: true, 111: true, 135: true, 137: true, 139: true, 143: true, 161: true, 179: true}

// isPortSuffix reports whether s, what follows an address and a ".",
// starts with a port and no further number: "8080.txt", "443".
func isPortSuffix(s string) bool {
	n := 0
	for n < len(s) && '0' <= s[n] && s[n] <= '9' {
		n++
	}
	port, err := strconv.Atoi(s[:n])
	if err != nil || s[0] == '0' || port > 65535 || port <= 255 && !commonPorts[port] {
		return false
	}
	rest := s[n:]
	return rest == "" || !isAlnumByte(rest[0]) && (rest[0] != '.' || len(rest) < 2 || rest[1] < '0' || rest[1] > '9')
}

// packageFileRe is the rest of a Debian or RPM package's file name after
// its version ("-1build1_amd64.deb"). Not other file types: a payload is
// named after its address as easily ("shell_10.1.2.3.exe").
var packageFileRe = regexp.MustCompile(`^[\w.+~:%-]*\.(?:u?deb|ddeb|rpm|dsc|changes|(?:orig|debian)\.tar)(?:$|[^\w-])`)

// joinedVersionRe is a word for a version, joined to it.
var joinedVersionRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:v|ver|version|release|firmware|fw)_$`)

// isJoinedVersion reports whether the dotted quad text[start:end], joined
// to a "_", is the version in a package's or program's name.
func isJoinedVersion(text string, start, end int) bool {
	if packageFileRe.MatchString(text[end:min(len(text), end+100)]) {
		return true
	}
	first, _, _ := strings.Cut(text[start:end], ".")
	n, _ := strconv.Atoi(first)
	return n <= maxVersionMajor && joinedVersionRe.MatchString(text[max(0, start-12):start])
}

// ipv4WildcardRe is a /24 written as a wildcard ("nmap 10.20.30.*").
// Group 1, the network, is replaced like an address's network; the ".*"
// stays, and detokenizeIPv4Wildcards restores it.
var ipv4WildcardRe = regexp.MustCompile(`\b((?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){2})\.\*`)

// cloudHostIPRe finds the address in an EC2 host name
// ("ec2-54-210-11-12.compute-1.amazonaws.com"). The name itself is on
// the built-in allowlist, so the domain detector, which would otherwise
// replace the address inside it, drops it; the address is the client's
// and is replaced here on its own, in the dashed form the restore takes.
var cloudHostIPRe = regexp.MustCompile(`\b(?:ec2|ip)-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\.(?:[a-z0-9-]+\.)*amazonaws\.com\b`)

// isOID reports whether the run is an SNMP OID under the ISO root
// ("1.3.6.1.4.1.311", ".1.3.6.1.2.1.1.1.0"): 6+ numbers starting with
// "1.3.". Not any long run: a table index such as net-snmp's
// "tcpConnState.10.20.30.40.22.10.20.30.5.5555" carries real addresses.
func (r *dottedRun) isOID(text string) bool {
	if r.parts < 6 {
		return false
	}
	run := text[r.start:r.end]
	if strings.HasPrefix(run, ".3.") && strings.HasSuffix(text[:r.start], "iso") {
		return true // net-snmp's own form, "iso.3.6.1.2.1.1.1.0"
	}
	return strings.HasPrefix(strings.TrimPrefix(run, "."), "1.3.")
}

// oidTableRe finds the addresses in the row index of the MIB-2 tables
// indexed by one, which snmpwalk prints as part of the OID:
// ipAddrTable and ipRouteTable (address), ipNetToMediaTable (interface,
// address), udpTable (address, port) and tcpConnTable (address, port,
// address, port).
var oidTableRe = func() *regexp.Regexp {
	const ip = `(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`
	return regexp.MustCompile(`(?:^|[^\d.A-Za-z])(?:\.?1|iso)\.3\.6\.1\.2\.1\.(?:4\.2[01]\.1\.\d+|4\.22\.1\.\d+\.\d+|7\.5\.1\.\d+|6\.13\.1\.\d+)\.` +
		ip + `(?:\.\d+(?:\.` + ip + `\.\d+)?)?\b`)
}()

// dottedRun is a run of digits and dots in a text and how many numbers it
// holds. An address is 4, or 5 when tcpdump appends the port
// ("10.0.0.5.443 > 10.0.0.6.80"); an SNMP OID is 6 or more
// ("1.3.6.1.4.1.311", ".1.3.6.1.2.1.1.1.0"), and only its first four
// happen to fit an address.
type dottedRun struct{ start, end, parts int }

// around sets r to the run holding text[start:end]. A run r already holds
// is not read again: a long one has many addresses in it.
func (r *dottedRun) around(text string, start, end int) {
	if r.start <= start && end <= r.end && r.parts > 0 {
		return
	}
	isRun := func(c byte) bool { return c == '.' || c >= '0' && c <= '9' }
	for start > 0 && isRun(text[start-1]) {
		start--
	}
	for end < len(text) && isRun(text[end]) {
		end++
	}
	*r = dottedRun{start: start, end: end}
	for part := range strings.SplitSeq(text[start:end], ".") {
		if part != "" {
			r.parts++
		}
	}
}

// Many vulnerable versions are shaped like an address: Oracle Database
// 11.2.0.4, WebLogic 10.3.6.0, Struts 2.3.15.1. A pentest leans on them
// to match CVEs, so a dotted quad is kept readable when the words right
// before it, or right after it, are the ones advisories use for
// versions. It is marked PreserveIfUnknown, not skipped: if the same /24
// is a real network in this session ("version 10.0.0.5" next to "host
// 10.0.0.5"), it is still redacted, so a mistaken reading cannot send a
// known address in clear. The same net covers a range: in "10.0.0.1
// through 10.0.0.255" the first address has no cue, is redacted, and
// takes the second with it.
//
// versionBeforeRe is the text before, a strong cue: "version",
// "versions", "ver", "fixed in" or "prior to", then a short gap of
// spaces (advisories often use a no-break space) and markup a report
// puts around a value (":", "=", quotes, "`", "*", ">"): "Version:
// 10.3.6.0", "**Version:** 10.3.6.0", "<version>10.3.6.0",
// {"version": "10.3.6.0"}. Never a line break, tab or "|": in an
// inventory or table those separate an address from a "Version" label
// or column. It
// must end exactly at the number, so "version 2c on 10.0.0.5" still
// redacts the address. Words that also lead to addresses ("from", "to",
// "and", "patched", "release") and a bare ">" (tcpdump prints it between
// two addresses) are not cues. A "v" written right against the number
// ("v10.3.6.0") never reaches this check: there is no word boundary
// before the digit, so ipv4Re does not match it.
//
// versionWeakBeforeRe holds the cues advisories use most ("before
// 3.5.2.5", "through 2.0.9.9", "up to, and including, 1.8.5.3", "plugin
// <= 1.7.0.13") but that also lead to addresses ("hosts up to
// 10.0.0.50", "hosts including 10.0.0.5", a diff's "< 10.0.0.5", code's
// "if ip <= ..."); a comparison also counts right after a product's
// capitalised name ("WebLogic <= 12.2.1.3"). "==" is no cue at all: code and capture filters
// compare addresses with it. One counts only after a software word (versionSubjectRe)
// earlier on the same line within the look-back: "plugin before",
// "versions up to", or the CVE wording "This issue affects X: from n/a
// through" and "found in X up to", which host lists do not use. A host
// word (hostWordRe: "hosts", "via", "pivot", "tunnel" ...) between that
// word and the cue undoes it. A line merely mentioning a CVE is not
// enough: scan findings always do.
//
// In a range the second number is what the first is (rangeStartRe):
// "versions 2.3.15.1 through 2.3.32.1" keeps both, "10.20.30.1 through
// 10.20.31.254" or "10.20.30.0/24 through ..." redacts both. A range
// from a number no address is written as ("Liferay Portal 7.4.3 through
// 7.4.3.112", "4.8.x before 4.8.5.1") is a version range (versionStartRe).
//
// Measured on 73,292 CVE descriptions and 60,163 OSV advisories
// (testlab/vdata); a bare list item ("3.5.2.4 and 3.5.2.5") or a product
// name alone ("NxFilter 4.3.2.5") is still redacted.
var (
	versionBeforeRe     = regexp.MustCompile(`(?i)\b(?:versions?|ver\.?|fixed in|prior to)[ \x{00A0}:="'` + "`" + `*>]*$`)
	versionWeakBeforeRe = regexp.MustCompile(`(?i)(?:\b(?:before|through|up to|including|until)|(?:^|[ \x{00A0}(])(?:<=?|>=|~>|≤))[ \x{00A0}]*,?[ \x{00A0}]*$`)
	versionSubjectRe    = regexp.MustCompile(`(?i)\b(?:versions?|plugin|theme|extension|module|package|library|firmware|affects|found in)\b|\bn/a\b`)
	hostWordRe          = regexp.MustCompile(`(?i)\b(?:hosts?|servers?|machines?|devices?|nodes?|systems?|targets?|ips?|address(?:es)?|subnets?|networks?|seen|via|pivot\w*|route[sd]?|routing|reach\w*|tunnel\w*|prox(?:y|ied))\b`)
	versionStartRe      = regexp.MustCompile(`(?:^|[^\d.])(?:\d+(?:\.\d+){2}|\d+(?:\.\d+)*\.[xX*])[ \x{00A0}]*,?[ \x{00A0}]*$`)
	productCompareRe    = regexp.MustCompile(`\b([A-Z][A-Za-z0-9+_-]*)[ \x{00A0}]*(?:<=?|>=|~>|≤)[ \x{00A0}]*$`)
	rangeStartRe        = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?[ \x{00A0}]*,?[ \x{00A0}]*$`)
)

// versionAfterRe is the text after: a release suffix ("2.3.15.1-RELEASE",
// "4.1.0.0.Final", "10.0.0.1-rc2"), "versions", or "and earlier", "or
// below", "and prior", "or later". Not a bare "version" or "and older"
// / "and above": an inventory writes "10.20.30.40 version 2.1" and
// "10.20.30.40 and older hosts".
var versionAfterRe = regexp.MustCompile(`(?i)^(?:[-.](?:RELEASE|SNAPSHOT|Final|GA|RC\d*|beta\d*|alpha\d*|M\d+)\b|[ \x{00A0}]+(?:versions\b|(?:and|or)[ \x{00A0}]+(?:earlier|below|prior|later)\b))`)

// browserRe is the name of a browser in a User-Agent, up to its version.
var browserRe = regexp.MustCompile(`(?:^|[^\w.-])(?:Chrome|Chromium|HeadlessChrome|CriOS|Edge?|EdgA|EdgiOS|OPR|OPiOS|Opera|Safari|Firefox|FxiOS|Vivaldi|YaBrowser|SamsungBrowser|UCBrowser|Brave|Whale|Electron)/$`)

// isVersionNumber reports whether the dotted quad text[start:end] is
// written as a version; see versionBeforeRe.
//
// A public address leads to its owner, so there the words are not enough:
// the first number must also be one versions start with
// (maxVersionMajor). It is no proof, as public addresses start low too,
// but it hides "Version: 54.210.11.12".
func isVersionNumber(text string, start, end int) bool {
	if !isVersionAt(text, start, end, 3) {
		return false
	}
	first, _, _ := strings.Cut(text[start:end], ".")
	if n, _ := strconv.Atoi(first); n <= maxVersionMajor {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(text[start:end], ".*"))
	return err == nil && addr.IsPrivate()
}

// maxVersionMajor is the highest first number a dotted quad is taken for
// a version with: Oracle's reach 23, WebLogic's 14.
const maxVersionMajor = 30

// versionLooseBeforeRe and versionLooseAfterRe are the cues that people
// also write about hosts ("scan 10.21.30.40 and later the rest", "prior
// to 10.23.30.40 going live"). They count only on a line that names
// software (see namesSoftware).
var (
	versionLooseBeforeRe = regexp.MustCompile(`(?i)\b(?:fixed in|prior to)[ \x{00A0}:="'` + "`" + `*>]*$`)
	versionLooseAfterRe  = regexp.MustCompile(`(?i)^[ \x{00A0}]+(?:and|or)[ \x{00A0}]+(?:earlier|below|prior|later)\b`)
	hostWorkRe           = regexp.MustCompile(`(?i)\b(?:hosts?|subnets?|ips?|address(?:es)?|scan\w*|nmap|ping\w*|pivot\w*|migrat\w*|going live|reach\w*)\b`)
	productNameRe        = regexp.MustCompile(`\b[A-Z][A-Za-z0-9+_-]+`)
	versionWordRe        = regexp.MustCompile(`(?i)\bversions?\b`)
)

// notProductNames are the capitalised words that open a sentence about a
// host as easily as one about software.
var notProductNames = map[string]bool{
	"fixed": true, "prior": true, "upgrade": true, "update": true, "the": true, "this": true,
	"in": true, "all": true, "any": true, "for": true, "from": true, "see": true, "use": true,
	"if": true, "it": true, "is": true, "we": true, "please": true, "note": true, "then": true,
	"check": true, "run": true, "test": true, "start": true, "stop": true, "todo": true, "ip": true,
}

// namesSoftware reports whether the line around text[start:end] speaks of
// software, by a word for it or a product's name, and not of a host.
func namesSoftware(text string, start, end int) bool {
	before := lineBefore(text, start, 160)
	after := text[end:min(len(text), end+48)]
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after = after[:i]
	}
	if hostWorkRe.MatchString(before[max(0, len(before)-64):]) || hostWorkRe.MatchString(after) {
		return versionWordRe.MatchString(before)
	}
	if versionSubjectRe.MatchString(before) || versionWordRe.MatchString(after) {
		return true
	}
	for _, name := range productNameRe.FindAllString(before, -1) {
		if !notProductNames[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

// lineBefore returns up to n bytes before start, from its own line only.
func lineBefore(text string, start, n int) string {
	before := text[max(0, start-n):start]
	return before[strings.LastIndexByte(before, '\n')+1:]
}

// isVersionAt is isVersionNumber, following a range back at most depth
// numbers; the bound only keeps a pathological run cheap.
func isVersionAt(text string, start, end, depth int) bool {
	before := lineBefore(text, start, 64)
	loose := versionLooseBeforeRe.MatchString(before) || versionLooseAfterRe.MatchString(text[end:])
	if loose && !namesSoftware(text, start, end) {
		return false
	}
	cue := versionBeforeRe.FindStringIndex(before)
	weak := false
	if cue == nil {
		if cue = versionWeakBeforeRe.FindStringIndex(before); cue != nil {
			weak = true
		}
	}
	if cue != nil {
		if m := rangeStartRe.FindStringSubmatchIndex(before[:cue[0]]); m != nil {
			// A range: the end is what the start is.
			off := start - len(before)
			return depth > 0 && isVersionAt(text, off+m[2], off+m[3], depth-1)
		}
		if !weak || versionStartRe.MatchString(before[:cue[0]]) {
			return true // a strong cue, or a range from "7.4.3" or "4.8.x", which no address is
		}
		// A comparison right after a product's name ("WebLogic <=
		// 12.2.1.3"); not a host word ("IP <=").
		if m := productCompareRe.FindStringSubmatch(before); m != nil && !hostWordRe.MatchString(m[1]) {
			return true
		}
		// A weak cue needs a software word before it, and no host word
		// between the two ("affects hosts up to 10.0.0.50").
		if subj := versionSubjectRe.FindAllStringIndex(before[:cue[0]], -1); subj != nil {
			if !hostWordRe.MatchString(before[subj[len(subj)-1][1]:cue[0]]) {
				return true
			}
		}
	}
	return versionAfterRe.MatchString(text[end:])
}

// isPairGroups reports whether v is eight colon-separated groups of
// exactly two hex digits, the way a fibre-channel WWN or an EUI-64 is
// printed. An IPv6 address is not written that way: its groups drop
// leading zeros but are rarely all two digits, and eight groups need no
// "::".
func isPairGroups(v string) bool {
	groups := strings.Split(v, ":")
	if len(groups) != 8 {
		return false
	}
	for _, g := range groups {
		if len(g) != 2 {
			return false
		}
	}
	return true
}

// --- IPv6 ------------------------------------------------------------------
//
// RE2 has no lookaround, so rather than trying to avoid matching inside
// a larger token via (?<!...)/(?!...), this uses a loose candidate
// regex (any maximal run of hex digits and colons) and leans entirely
// on netip.ParseAddr for precision. \b doesn't work well as a boundary
// here (":" is a non-word character, so a leading "::"
// after whitespace has no word/non-word transition for \b to anchor on),
// so this deliberately matches on the character class alone;
// candidate's edges are already exact because the regex stops at the
// first character outside [0-9A-Fa-f:]. Requiring at least two colons in
// code (not in the regex; it's awkward to express "at least 2 colons
// somewhere in a variable-length run" as a single RE2 pattern) rejects a
// bare hex number immediately; ParseAddr rejects everything else that
// isn't a real address, including a MAC address, which looks
// superficially similar (hex groups separated by colons) but is
// syntactically invalid IPv6 (6 groups of exactly 2 hex digits, no valid
// "::" compression), so it fails to parse and is skipped for free.
var ipv6CandidateRe = regexp.MustCompile(`[0-9A-Fa-f:]{2,64}`)

// ipv6StartRe is how the addresses in use begin: global, unique local,
// link-local, multicast, and NAT64.
var ipv6StartRe = regexp.MustCompile(`(?i)^(?:[23][0-9a-f]{3}|f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]|ff[0-9a-f]{2}|64:ff9b):`)

// isIPv6 reports whether s is an IPv6 address.
func isIPv6(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6()
}

// trimIPv6 returns the part of val that is the address, where a line
// number, a column or a label stands before it ("hosts.txt:7:2a03:...") or
// a port after it. val is returned whole if it is an address, unless it
// begins as none does and one that does is inside.
func trimIPv6(val string) (from, to int) {
	if isIPv6(val) && (ipv6StartRe.MatchString(val) || strings.HasPrefix(val, "::") || strings.IndexByte(val, ':') > 3) {
		return 0, len(val)
	}
	for from := 0; from < len(val); {
		if rest := val[from:]; ipv6StartRe.MatchString(rest) {
			if isIPv6(rest) {
				return from, len(val)
			}
			// Eight groups and a port.
			if i := strings.LastIndexByte(rest, ':'); i > 0 && len(rest)-i <= 6 &&
				strings.Trim(rest[i+1:], "0123456789") == "" && isIPv6(rest[:i]) {
				return from, from + i
			}
		}
		i := strings.IndexByte(val[from:], ':')
		if i < 0 {
			break
		}
		from += i + 1
	}
	return 0, len(val)
}

// formatIPv6Groups renders an even-length byte slice as colon-separated
// 4-hex-digit groups, e.g. formatIPv6Groups([]byte{0,0,0,0,0,0,0x12,0x34})
// -> "0000:0000:0000:1234". Used to render the preserved interface-ID
// half of an IPv6 address in canonical form.
func formatIPv6Groups(b []byte) string {
	groups := make([]string, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		groups = append(groups, fmt.Sprintf("%02x%02x", b[i], b[i+1]))
	}
	return strings.Join(groups, ":")
}

// minIPv6HexDigits is the fewest explicit hex digits (not colons) a
// candidate must contain before it's even tried against netip.ParseAddr.
// Bare "::" (zero hex digits) is a syntactically valid, complete IPv6
// address (the "unspecified"
// address), and short forms like "d::" (one hex digit) are valid too,
// but both shapes are also exactly what C++/Rust/Ruby scope resolution,
// LDIF's "attribute:: value" notation, and even prose quoting a
// colon-delimited protocol string look like. A genuinely allocated
// address a pentest target would actually use (link-local, ULA, or
// global) virtually always carries substantially more explicit hex
// content than that, even fully compressed (e.g. "fe80::1" already has
// 5 hex digits). This is a shape/volume heuristic, not a semantic one:
// it can't be fooled by picking hex-looking segment names, but it also
// can't tell a genuinely rare, hand-crafted low-hex-content real address
// from a false positive: an explicit, deliberate trade favoring the
// vastly more common false-positive class over that vanishingly rare
// true-positive shape.
const minIPv6HexDigits = 4

func countHexDigits(s string) int {
	n := 0
	for _, r := range s {
		if r != ':' {
			n++
		}
	}
	return n
}

type ipv6Detector struct{}

// mappedHexRe is an IPv4 address in IPv6 notation, in hex.
var mappedHexRe = regexp.MustCompile(`(?i)^::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}$`)

func (ipv6Detector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range ipv6CandidateRe.FindAllStringIndex(text, -1) {
		// "2001:db8::5: connection refused": a log's "address: message"
		// colon is not part of the address. An address can end in "::",
		// never in a single ":".
		if v := text[loc[0]:loc[1]]; strings.HasSuffix(v, ":") && !strings.HasSuffix(v, "::") {
			loc[1]--
		}
		// An IPv4 address written inside IPv6 notation ("::ffff:10.1.2.3",
		// "64:ff9b::10.1.2.3"): the candidate stops at the first dot,
		// taking the IPv4's first octet as an IPv6 group and leaving the
		// rest visible. End it at the last colon instead, so the IPv4
		// detector gets the whole dotted address.
		if loc[1]+1 < len(text) && text[loc[1]] == '.' && text[loc[1]+1] >= '0' && text[loc[1]+1] <= '9' {
			if i := strings.LastIndexByte(text[loc[0]:loc[1]], ':'); i >= 0 {
				loc[1] = loc[0] + i + 1
			}
		}
		from, to := trimIPv6(text[loc[0]:loc[1]])
		loc[0], loc[1] = loc[0]+from, loc[0]+to
		val := text[loc[0]:loc[1]]
		if strings.Count(val, ":") < 2 {
			continue
		}
		if countHexDigits(val) < minIPv6HexDigits {
			continue // e.g. "::" or "d::": syntactically valid but far more likely a code/protocol separator than a real address
		}
		if strings.HasPrefix(val, "::") && !mappedHexRe.MatchString(val) && loc[0] > 0 && isAlnumByte(text[loc[0]-1]) && !afterEscape(text, loc[0]) {
			continue // "backup.acme.local::1234": a name, and what follows it
		}
		if isPairGroups(val) {
			continue // "50:01:43:80:12:34:56:78": a fibre-channel WWN, not an address
		}
		if strings.HasPrefix(strings.ToLower(val), tokenstore.TokenIPv6NetworkPrefix) {
			continue // already a token
		}
		addr, err := netip.ParseAddr(val)
		if err != nil {
			continue // candidate wasn't actually a valid IPv6 address
		}
		if !addr.Is6() {
			continue
		}
		if isReservedIP(addr) {
			continue // ::1, or the RFC 3849 documentation range
		}

		// Same principle as IPv4: tokenize the /64 network (first 64
		// bits), preserve the interface ID (last 64 bits): two real
		// addresses on the same /64 stay visibly related. As16() gives
		// the full 128-bit form regardless of how "::" compressed the
		// input, so there's no manual compression-parsing needed.
		b := addr.As16()
		networkKey := hex.EncodeToString(b[:8])
		lookups := []lookup{{Real: networkKey, Type: tokenstore.EntityIPv6Network}}
		host := ipv6HostLookup(b[8:])
		if host.Real != "" {
			lookups = append(lookups, host)
		}
		out = append(out, Detection{
			Start: loc[0], End: loc[1],
			Lookups: lookups,
			Format: func(tokens []string) string {
				hostPart := formatIPv6Groups(b[8:])
				if len(tokens) > 1 {
					hostPart = ipv6HostToken(tokens[1])
				}
				full := tokens[0] + ":" + hostPart
				if addr, err := netip.ParseAddr(full); err == nil {
					return writeIPv6Like(addr, val)
				}
				return full
			},
		})
	}
	return out, nil
}

// --- phone (US/NANP-shaped) ----------------------------------------------

// phoneRe covers both conversational formats (555-867-5309, 555.867.5309,
// (555) 867-5309) and the whois-style "+1.4155551234" format: a country
// code, a single dot, then the remaining digits with no further
// separators, which is how registrars commonly report registrant phone
// numbers. After a ")" the separator is optional: "(555)867-5309". A
// number with no separators at all counts only as "+1" and ten digits
// that can be a US number ("+14155550100"), and not after a letter or
// digit, where the "+" is a sum.
var phoneRe = regexp.MustCompile(`\b(?:\+1[-. \t]?)?\(?(?:\d{3}\)[-. \t]?|\d{3}[-. \t])\d{3}[-. \t]\d{4}\b|\+1\.\d{10}\b|\+1[2-9]\d{2}[2-9]\d{6}\b`)

// phoneExtensionRe is one with an extension joined to it, "415-555-0100x12",
// which is group 1 and stays.
var phoneExtensionRe = regexp.MustCompile(`(?:\b(?:\+1[-. \t]?)?\(?(?:\d{3}\)[-. \t]?|\d{3}[-. \t])\d{3}[-. \t]\d{4}|\+1\.\d{10}|\+1[2-9]\d{2}[2-9]\d{6})((?i:x|ext)\d{0,6})\b`)

// phoneWrappedRe is one that a line break cuts in two: with its area code in
// brackets (group 1), or written another way.
var phoneWrappedRe = regexp.MustCompile(`((?:\+1[-. \t]?)?\(\d{3}\)|\+1[-. \t]?\d{3}[-. \t]?)(?:[-. ]?\r?\n[ \t]*\d{3}[-. \t]|[-. \t]?\d{3}[-. ]?\r?\n[ \t]*)\d{4}\b|\b\d{3}(?:[-. ]?\r?\n[ \t]*\d{3}[-. ]|[-. ]\d{3}[-. ]?\r?\n[ \t]*)\d{4}\b`)

// digitBreaks returns the pairs of lines with a digit or a ")" at the end of
// the first and a digit at the start of the second.
func digitBreaks(text string) (out [][2]int) {
	for pos := 0; ; {
		i := strings.IndexByte(text[pos:], '\n')
		if i < 0 {
			return out
		}
		i += pos
		pos = i + 1
		before, after := strings.TrimRight(text[max(0, i-4):i], " \t\r.-"), strings.TrimLeft(text[i+1:min(len(text), i+200)], " \t(")
		if before == "" || after == "" || !isDigitByte(after[0]) || !isDigitByte(before[len(before)-1]) && before[len(before)-1] != ')' {
			continue
		}
		start, _ := lineAt(text, i)
		_, end := lineAt(text, i+1)
		out = append(out, [2]int{start, end})
	}
}

// wrappedPhones finds the numbers cut in two by a line break. Lists of ports
// look alike, so one without brackets or "+1" needs a word before it on its
// line, and no usual port in it.
func wrappedPhones(text string) (out [][]int) {
	for _, m := range matchLines(phoneWrappedRe, text, digitBreaks(text)) {
		if m[2] < 0 {
			line := text[max(strings.LastIndexByte(text[:m[0]], '\n')+1, m[0]-200):m[0]]
			groups := strings.FieldsFunc(text[m[0]:m[1]], func(r rune) bool { return r < '0' || r > '9' })
			if !strings.ContainsFunc(line, unicode.IsLetter) || slices.ContainsFunc(groups, func(g string) bool { return listNumbers[g] }) {
				continue
			}
		}
		out = append(out, []int{m[0], m[1]})
	}
	return out
}

// hasExtension reports whether an "x" or an "e" stands right behind four
// digits somewhere.
func hasExtension(text string) bool {
	digits := 0
	for i := range len(text) {
		c := text[i]
		if isDigitByte(c) {
			digits++
			continue
		}
		if digits >= 4 && (c|0x20 == 'x' || c|0x20 == 'e') {
			return true
		}
		digits = 0
	}
	return false
}

type phoneDetector struct{}

func (phoneDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	locs := append(phoneRe.FindAllStringIndex(text, -1), wrappedPhones(text)...)
	if hasExtension(text) {
		for _, m := range phoneExtensionRe.FindAllStringSubmatchIndex(text, -1) {
			locs = append(locs, []int{m[0], m[2]})
		}
	}
	for _, loc := range locs {
		// "\b" cannot sit before "(", so "(212) 734-2196" matches from
		// the "2" and its ")" would be replaced while the "(" stayed.
		// Take the "(" in too when the area code is closed by ")".
		if loc[0] > 0 && text[loc[0]-1] == '(' && loc[1]-loc[0] > 3 && text[loc[0]+3] == ')' {
			loc[0]--
		}
		val := text[loc[0]:loc[1]]
		if len(val) == 12 && strings.HasPrefix(val, "+1") && loc[0] > 0 && isAlnumByte(text[loc[0]-1]) &&
			strings.Trim(val[1:], "0123456789") == "" {
			continue // "x+14152670137"
		}
		digits := stripNonDigits(val)
		digits = digits[len(digits)-10:]
		if !isUSNumber(digits) || digits[3:8] == "55501" && len(val) > 12 || isNumberList(text, loc[0], loc[1]) {
			continue // no number in use, already a token, or a list of ports
		}
		out = append(out, Detection{
			Start: loc[0], End: loc[1],
			Lookups: []lookup{{Real: canonicalUS(digits), Type: tokenstore.EntityPhone, was: val}},
			Format:  func(tokens []string) string { return fillDigits(val, stripNonDigits(tokens[0])) },
		})
	}
	return out, nil
}

// --- international phone (non-NANP, "+"-prefixed) -------------------------
//
// phoneRe above only covers NANP-shaped numbers (with or without a "+1")
// and the whois dot-separated format. A general international number
// ("+91 98765 43210", "+44 20 7946 0958", ...) has no single regex shape;
// group sizes and lengths vary by country. This uses the same "loose
// candidate, precise Go-side validation" split as the IPv6 detector: a
// permissive regex finds anything shaped like "+ digits and common
// separators", then parseIntlPhone (intlphone.go) validates it against a
// curated real-calling-code table and plausible length bounds; see that
// file's doc comment for why this is a deliberately hand-rolled check
// rather than a full libphonenumber-equivalent dependency.
//
// The store key is the canonical "+<cc><subscriber digits>" (E.164-style,
// no separators), not the exact matched text, so "+91 98765 43210" and
// "+919876543210" (same number, different
// human formatting) share one token, the same reasoning as lowercasing a
// domain before using it as a store key. One consequence: Detokenize
// restores that canonical digit form, not necessarily byte-identical to
// however the original was written, unlike the NANP phoneDetector above,
// which stores the literal matched text and round-trips byte-exact
// because it has no cross-format dedup need to solve.
// The separator class deliberately excludes newlines (space/tab only,
// not \s): in text like "+91-9845012345\n3. Jane Roe" (a phone number
// at the end of a numbered list item), \s would match the newline and
// pull the next line's "3" in as if it were another digit of the phone
// number. Since the whole match becomes the replacement span (unlike
// Snyk/Azure-key above, whose capture group insulates them from this),
// that would silently drop "\n3" from the output, corrupting the list
// numbering below.
var intlPhoneCandidateRe = regexp.MustCompile(`\+[1-9](?:[ \t]?\(0\)[ \t]?\d|[ \t]\(\d|\)[ \t]\d|[ \t().-]?\d){6,14}`)

// ownIntlPhoneTokenRe matches this detector's OWN emitted output shape:
// "+<real country code>-" followed by the minted subscriber token
// ("555-" + 4 digits). See intlPhoneDetector.Format below for where
// that shape is produced, and engine.go's intlPhoneTokenRe for where
// it's parsed back.
//
// The guard exists because the fake output is itself syntactically a
// valid-looking international number: without it, re-scanning a prior
// turn's output echoed back in conversation history would mint an
// entirely new, different fake number every time, breaking both
// idempotency and the "same real value always maps to the same
// placeholder" guarantee.
//
// Anchored to the whole candidate rather than a substring test for
// TokenIntlPhonePrefix, because "555-" is four ordinary characters that
// turn up inside real human phone formatting all the time: an Indian
// mobile written "+91-98555-01234" contains it by coincidence, and a
// substring test reads that as already-tokenized and sends the real
// number to the model untouched, while the same number written with
// spaces is redacted normally.
//
// A token that a wider greedy match swallows along with adjacent digits
// (e.g. "+91-555-4953 4567" in a column of numbers) won't match this
// anchored pattern, and doesn't need to: the whole token is a
// registered wire span, so Engine.filterAlreadyTokenized drops any
// detection overlapping it, from the store rather than by shape guess.
var ownIntlPhoneTokenRe = regexp.MustCompile(`^\+\d{1,3}-` + regexp.QuoteMeta(tokenstore.TokenIntlPhonePrefix) + `\d{4}$`)

type intlPhoneDetector struct{}

func (intlPhoneDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	locs := intlPhoneCandidateRe.FindAllStringIndex(text, -1)
	for _, loc := range locs {
		loc[1] = intlPhoneEnd(text, loc[0], loc[1])
	}
	for _, loc := range append(locs, wrappedIntlPhones(text)...) {
		val := text[loc[0]:loc[1]]

		if ownIntlPhoneTokenRe.MatchString(val) {
			continue // already a token
		}

		cc, subscriber, ok := parseIntlPhone(val)
		if !ok {
			continue
		}
		if writtenDateRe.MatchString(val) || plusIPv4Re.MatchString(val) || strings.Contains(val, ".") && exponentRe.MatchString(text[loc[1]:]) {
			continue
		}
		if (loc[0] == 0 || strings.IndexByte(" \t\n", text[loc[0]-1]) >= 0) && isSpacedAadhaar(val[1:]) {
			continue // a diff's "+" in front of another number
		}
		real, typ := "+"+cc+subscriber, tokenstore.IntlPhoneType(len(subscriber))
		if typ == tokenstore.EntityIntlPhone {
			real = val // too short for a placeholder of its length
		}

		out = append(out, Detection{
			Start: loc[0], End: loc[1],
			Lookups: []lookup{{Real: real, Type: typ}},
			Format: func(tokens []string) string {
				if !strings.HasPrefix(tokens[0], tokenstore.TokenIntlPhonePrefix) {
					return fillDigits(val, tokens[0])
				}
				// The real country calling code is preserved literally,
				// the same principle as a domain's public suffix, so Claude
				// retains the number's country/region context; only the
				// subscriber portion (tokens[0]) is opaque.
				return fmt.Sprintf("+%s-%s", cc, tokens[0])
			},
		})
	}
	return append(out, ukPhones(text)...), nil
}

// --- JWT -------------------------------------------------------------------

var jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.` + keyEnd(`[A-Za-z0-9_-]`, 10, 0))

var jwtDetector = wholeMatchDetector{jwtRe, tokenstore.EntityJWT, tokenstore.TokenJWTPrefix}

// --- Flask itsdangerous-signed tokens --------------------------------------
//
// A Flask CSRF token like "csrf_token=ImMyYjM3YWJhN2RlNzg0MDM0NDgw
// OTM3ZjhjMGU2ZjI5ZGVjMzVmZjYi.Dudyfw.q4PuqxwtjVP8GhkK5xzf1dsLYg" would
// otherwise pass through completely untouched: decoding the first
// segment shows it's itsdangerous's URLSafeTimedSerializer format
// (payload.timestamp.signature), the standard way Flask apps sign CSRF
// tokens and session cookies. Same 3-dot-segment shape as a JWT, but it
// never starts with "eyJ" (that's a JSON header specifically;
// itsdangerous payloads aren't JSON), so jwtRe correctly doesn't match
// it; it genuinely isn't a JWT.
//
// Two ways to close this gap, with different false-positive tradeoffs:
// broaden the JWT-shape match to drop the "eyJ" requirement (any 3
// generic dot-separated base64url segments), or keep the shape narrow
// but require nearby context. The former is a meaningfully bigger
// false-positive surface: "3 dot-separated alnum/hyphen/underscore
// segments, each 10+ chars" is generic enough to risk matching things
// like a version-qualified namespaced identifier. Chose the latter:
// require a keyword (csrf_token=, session=, or the literal word
// itsdangerous) within a tight window before the value, the same
// PrefixRegex technique already used for snykRe. Trade-off accepted
// deliberately: this will miss itsdangerous tokens used for other
// purposes (password-reset/email-confirmation tokens under a different
// variable name): narrower coverage in exchange for not firing on
// unrelated dot-separated text.
// The middle segment (itsdangerous's base64url-encoded 4-byte Unix
// timestamp) is inherently short (a real timestamp segment is only
// around 6 characters , e.g. "Dudyfw"), so only the payload and
// signature segments require a meaningful minimum length; requiring 10+
// on all three (a generic "3 long segments" assumption) would miss the
// real-world shape entirely.
var itsdangerousRe = regexp.MustCompile(`(?i:csrf_token|csrftoken|session|itsdangerous)(?:.|[\n\r]){0,20}?\b([A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,10}\.` + keyEnd(`[A-Za-z0-9_-]`, 15, 0) + `)`)

type itsdangerousDetector struct{}

func (itsdangerousDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range itsdangerousRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		val := text[start:end]
		if tokenstore.IsSecretPlaceholder(val) || strings.HasPrefix(val, tokenstore.TokenJWTPrefix) {
			continue // already a token
		}
		if jwtRe.MatchString(val) {
			continue // JWT-shaped (starts with eyJ); let jwtDetector claim it instead
		}
		d := simpleDetection(start, end, val, tokenstore.EntityItsdangerousToken)
		switch strings.ToLower(text[m[0] : m[0]+4]) {
		case "csrf":
			d.Lookups[0].label = "csrf"
		case "sess":
			d.Lookups[0].label = "session"
		}
		out = append(out, d)
	}
	for _, sp := range djangoSessions(text) {
		d := simpleDetection(sp[0], sp[1], text[sp[0]:sp[1]], tokenstore.EntityItsdangerousToken)
		d.Lookups[0].label = "session"
		out = append(out, d)
	}
	return out, nil
}

// --- Bearer / opaque API tokens --------------------------------------------
//
// Matches only the token VALUE, not the literal word "Bearer"; that word
// is protocol furniture, not PII, and leaving it visible costs nothing
// while helping Claude recognize "this is an auth header" at a glance.
// JWT-shaped bearer tokens are deliberately left to jwtDetector instead of
// being claimed here too, so each secret is redacted by exactly one
// detector rather than two overlapping ones fighting over the same span.
var bearerRe = regexp.MustCompile(`(?i)\bBearer[ \t]+([A-Za-z0-9_\-.~+/]{20,}={1,2}\b|` + keyEnd(`[A-Za-z0-9_\-.~+/]`, 20, 0) + `)`)

// bareCredentialKeywordRe is a real leak found live: bearerRe alone only
// catches a token framed as an HTTP Authorization header ("Bearer
// <token>"). A real API key handed to the model as a bare value in
// ordinary chat/documentation prose -- "you can use this key <token>
// save it", "API key: <token>" -- carries no such framing at all, and
// went completely unredacted, repeatedly, because nothing else in this
// detector set claims a bare high-entropy value with no other shape to
// anchor on. Same keyword-anchored-window technique already used for
// hashKeywordRe/awsSecretKeyKeywordRe: only claim a candidate value when
// a real credential-labeling keyword appears before it, not any bare
// 20+ char token-shaped string unconditionally (that would be a
// false-positive minefield -- git SHAs, session IDs, correlation IDs
// are all the same shape).
//
// The 0,200 window is deliberately much wider than hashKeywordRe's 0,80:
// confirmed from the real leak that real-world phrasing puts substantial
// text between the keyword and the value -- a sentence explaining what
// the key is for and how to use it, THEN the value, easily 100+
// characters. Still lazy ({0,200}?), so it only ever claims the CLOSEST
// candidate after the keyword, never reaching past a nearer one.
//
// The candidate value class is deliberately NARROWER than bearerRe's --
// [A-Za-z0-9_-] only, no ".", "/", "+", "~", or "=" padding. bearerRe can
// safely allow those (a URL essentially never follows "Bearer " directly,
// so its tight adjacency alone rules out false matches), but this
// detector's much wider 200-char window doesn't have that protection: a
// real ordinary URL sitting within 200 chars of any trigger keyword is a
// completely routine thing to find in pentest-adjacent text, and "." /
// "/" are exactly the characters URLs are made of. With the wider
// bearerRe-style class, a single sentence mentioning "SECRET_KEY"
// followed by an ordinary Django docs URL shreds into two bogus
// "credentials" -- the domain and the URL fragment. Real
// vendor API keys (the motivating case) are essentially always
// underscore/hyphen-separated alphanumeric segments, never containing
// "."/"/" themselves, so this loses no real coverage for the actual
// target shape. Known, accepted narrower miss: a bare (non-AWS-specific)
// classic base64 secret using "+"/"/" in this exact bare-with-keyword
// framing won't match -- the same tradeoff already accepted elsewhere in
// this file (see awsSecretKeyKeywordRe, which needs its own specific
// keyword for exactly that shape).
//
// This window also over-claims plain-English identifiers sitting near
// a keyword -- an env var NAME (not its value,
// e.g. "WIDGETCORP_SERVICE_API_KEY_CONFIG_NAME") or a URL path slug
// (e.g. "std-setting-SECRET_KEY-reference-page"), both 20+ char runs of
// nothing but letters/underscores/hyphens. Every credential shape this
// detector set recognizes anywhere in this file -- vendor API keys, AWS
// keys, JWTs, password hashes -- is generated from random bytes, so it
// always mixes digits in with letters; a run with zero digits across
// 20+ characters is a reliable, general signal of "human-authored
// identifier," not "generated secret." See the digit check in
// bearerDetector.Detect below, applied only to matches from this regex
// (not bearerRe's tightly-framed "Bearer <token>" matches, which don't
// need it and are left alone).
//
// The keyword is delimited by any non-alphanumeric character, not \b:
// "_" is a word character to \b, so a keyword inside an env-var-style
// name -- REACT_APP_WSO2_CLIENT_SECRET, MY_SERVICE_API_KEY, the most
// common way a credential is labeled in a config dump -- had no word
// boundary in front of it and never matched, and its value leaked. The
// delimiters are consumed rather than asserted (RE2 has no lookbehind),
// which is harmless: only capture group 1, the value, is ever used.
//
// client_id and consumer_key/consumer_secret are OAuth client
// credentials (an id/secret pair, e.g. WSO2's), labeled exactly like the
// API keys above. session_secret/session_key/cookie_secret are the
// signing secret of Flask/Express/Rails sessions, and app_key Laravel's
// encryption key, as written in .env files.
var bareCredentialKeywordRe = regexp.MustCompile(`(?i:(?:^|[^a-z0-9])(?:api[ _-]?key|access[ _-]?token|auth[ _-]?token|secret[ _-]?key|client[ _-]?secret|client[ _-]?id|consumer[ _-]?(?:key|secret)|auth[ _-]?key|access[ _-]?key|api[ _-]?secret|session[ _-]?(?:secret|key)|cookie[ _-]?secret|app[ _-]?key)(?:$|[^a-z0-9]))(?:.|[\n\r]){0,200}?\b(` + keyEnd(`[A-Za-z0-9_-]`, 20, 0) + `)`)

// labelledKeyRe is a value long enough for the two above.
var labelledKeyRe = regexp.MustCompile(`^.{20,}$`)

// bareCredentialAdjacentRe is bareCredentialKeywordRe's keyword list
// with the value straight after the label ("secret_key: X",
// "SECRET_KEY = 'X'", "\"client_secret\": \"X\""), where "/", "+" and
// "=" padding are allowed, from 12 characters (short client secrets
// exist; the shape checks below keep paths out). bareCredentialKeywordRe leaves them out
// because of its 200-character window (see there), but that left a
// base64 secret half hidden: the old class claimed only the run after
// its last "/", and everything before went out in clear. Right after
// the label there is no room for a nearby URL, which was the reason to
// leave them out, so the full value is claimed here and wins the
// overlap as the longer match. bearerDetector.Detect only uses a match
// that has a "/" or "+" (anything else bareCredentialKeywordRe already
// claims whole) and that does not look like a path: no leading "/" or
// "./", nothing like ".ext", ":" or "@" right after it, and either a "+"
// or "=" or letters in both cases.
var bareCredentialAdjacentRe = regexp.MustCompile(`(?i:(?:^|[^a-z0-9])(?:api[ _-]?key|access[ _-]?token|auth[ _-]?token|secret[ _-]?key|client[ _-]?secret|client[ _-]?id|consumer[ _-]?(?:key|secret)|auth[ _-]?key|access[ _-]?key|api[ _-]?secret|session[ _-]?(?:secret|key)|cookie[ _-]?secret|app[ _-]?key)["']?[ \t]*[:=][ \t]*["']?)([A-Za-z0-9_+/-]{12,}={0,2})`)

// isAdjacentSecret reports whether a bareCredentialAdjacentRe value at
// text[start:end] is one to claim; see that regex's doc comment.
func isAdjacentSecret(text string, start, end int) bool {
	val := text[start:end]
	if !strings.ContainsAny(val, "/+") || !strings.ContainsAny(val, "0123456789") {
		return false
	}
	// A relative path ("config/keys/prod2024/svc") is one case of letters;
	// base64 mixes both, or shows its "+" or "=".
	if !strings.ContainsAny(val, "+=") &&
		(!strings.ContainsAny(val, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") || !strings.ContainsAny(val, "abcdefghijklmnopqrstuvwxyz")) {
		return false
	}
	if strings.HasPrefix(val, "/") || strings.HasPrefix(val, "./") || strings.HasPrefix(val, "-") {
		return false
	}
	if end < len(text) {
		switch text[end] {
		case ':', '@':
			return false
		case '.':
			if end+1 < len(text) && isAlnumByte(text[end+1]) {
				return false
			}
		}
	}
	return true
}

// awsSecretValueShapeRe is the exact value shape awsSecretKeyKeywordRe
// requires (40 base64-alphabet characters, no underscore/hyphen/tilde).
// bareCredentialKeywordRe's keyword list overlaps with AWS's own labeling
// ("aws_secret_access_key" contains "access_key") and its value character
// class is a superset of this one, so without some check a value like
// this would get claimed here too, with the wrong, generic bearer-token
// format instead of the structured AWS-secret-key one both detectors
// would otherwise agree on.
//
// This shape check alone is deliberately NOT sufficient to defer, and
// bearerDetector.Detect doesn't use it that way (see there): confirmed
// live, an ordinary 40-char hex git commit SHA near an unrelated keyword
// ("access token") matches this shape too, and deferring unconditionally
// on shape meant it got skipped entirely: no redaction at all, not even
// the generic bearer-token placeholder. Deferring must additionally
// confirm an AWS-secret-labeling keyword genuinely preceded THIS value
// (i.e. awsSecretKeyKeywordRe itself would also claim the identical
// span), not just that the value happens to be the right shape.
var awsSecretValueShapeRe = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)

// basicAuthRe matches an HTTP Basic credential: "Basic " then standard
// base64 of "user:password". Unlike a bearer token it can be short (a
// 4-char user and password encode to 12 characters), so the length
// floor that keeps bearerRe precise doesn't apply; isBasicCredential
// does that job instead, by decoding it.
var basicAuthRe = regexp.MustCompile(`\b(?i:basic)[ \t]+([A-Za-z0-9+/]{4,}={0,2})(?:[^A-Za-z0-9+/=]|$)`)

// isBasicCredential reports whether b64 really is a Basic credential: it
// decodes as padded standard base64 to printable text containing the
// ":" between user and password. Ordinary words after "Basic" ("Basic
// authentication is enabled") fail this, so the detector never fires on
// prose.
func isBasicCredential(b64 string) bool {
	// Padding is optional in practice: some clients strip the "=".
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
	if err != nil || !utf8.Valid(raw) || !bytes.ContainsRune(raw, ':') {
		return false
	}
	for _, r := range string(raw) {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

type bearerDetector struct{}

func (bearerDetector) Detect(text string) ([]Detection, error) {
	var out []Detection

	// Spans genuinely preceded by an AWS-secret-labeling keyword (not
	// just shaped like one); see awsSecretValueShapeRe's doc comment.
	awsAnchored := make(map[[2]int]bool)
	for _, m := range awsSecretKeyKeywordRe.FindAllStringSubmatchIndex(text, -1) {
		awsAnchored[[2]int{m[2], m[3]}] = true
	}

	claim := func(start, end int) {
		val := text[start:end]
		if tokenstore.IsSecretPlaceholder(val) || strings.HasPrefix(val, tokenstore.TokenJWTPrefix) {
			return // already a token
		}
		if jwtRe.MatchString(val) {
			return // JWT-shaped; let jwtDetector claim it instead
		}
		if slices.ContainsFunc(ownKeyDetectors, func(d wholeMatchDetector) bool { return tokenstore.IsKeyPlaceholder(d.entity, val, d.tokenMarker) }) {
			return // the placeholder of a key; see tokenKind
		}
		if awsKeyRe.MatchString(val) {
			return // AWS-key-ID shaped; let awsKeyDetector claim it instead
		}
		if awsSecretValueShapeRe.MatchString(val) && awsAnchored[[2]int{start, end}] {
			return // genuinely AWS-secret-keyword-anchored; let awsKeyDetector claim it with the right format
		}
		out = append(out, simpleDetection(start, end, val, tokenstore.EntityBearerToken))
	}
	for _, m := range bearerRe.FindAllStringSubmatchIndex(text, -1) {
		// Capture group 1: the token, not "Bearer ".
		if val := withoutLine(labelledKeyRe, text[m[2]:m[3]]); val != "" {
			claim(m[2], m[2]+len(val))
		}
	}
	for _, m := range basicAuthRe.FindAllStringSubmatchIndex(text, -1) {
		if isBasicCredential(text[m[2]:m[3]]) {
			claim(m[2], m[3]) // capture group 1: the credential, not "Basic "
		}
	}
	for _, m := range bareCredentialKeywordRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[2]+len(withoutLine(labelledKeyRe, text[m[2]:m[3]]))
		if !strings.ContainsAny(text[start:end], "0123456789") {
			continue // no digit at all -- an ordinary identifier/slug/name, not a generated secret
		}
		if isCodeName(text, start, end) {
			continue
		}
		claim(start, end)
	}
	for _, m := range bareCredentialAdjacentRe.FindAllStringSubmatchIndex(text, -1) {
		if isAdjacentSecret(text, m[2], m[3]) {
			claim(m[2], m[3])
		}
	}
	if containsAny(text, "ession_", "ESSION_", "ecurity_", "ECURITY_", "ecurity-", "essionT") {
		for _, m := range awsSessionTokenRe.FindAllStringSubmatchIndex(text, -1) {
			claim(m[2], m[3])
		}
	}
	for _, sp := range appSecrets(text) {
		claim(sp[0], sp[1])
	}
	for _, m := range djangoSecretKeyRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if start < 0 {
			start, end = m[4], m[5]
		}
		if v := text[start:end]; strings.ContainsAny(v, "0123456789") && v[0] != '$' && v[0] != '{' {
			claim(start, end)
		}
	}
	return out, nil
}

// awsSessionTokenRe is the token of temporary AWS credentials, by the
// names the CLI, the SDKs and requests use. It is hundreds of characters
// of base64.
var awsSessionTokenRe = regexp.MustCompile(`(?i)\b(?:aws_session_token|aws_security_token|sessiontoken|x-amz-security-token)["']?[ \t]*(?:=>|[:=])[ \t]*["']?([A-Za-z0-9+/_=-]{80,})`)

// djangoSecretKeyRe is Django's SECRET_KEY, whose generated value
// (django-admin startproject) draws on "!@#$%^&*(-_=+)" as well as
// letters and digits: the keyword rules above stop at the first such
// character and leave most of it in clear. The whole value is taken,
// quoted or not, from 30 characters of exactly that set (so a path
// with "/" or ":" is not one); a reference ("${SECRET_KEY}",
// "os.environ.get(...)") is short or starts with "$"/"{".
var djangoSecretKeyRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:django_)?secret_key["']?[ \t]*[:=][ \t]*(?:["']([A-Za-z0-9!@#$%^&*()_=+-]{30,})["']|([A-Za-z0-9!@#$%^&*()_=+-]{30,}))`)

// --- Session cookies ----------------------------------------------------
//
// A session cookie's value is as good as the user's password while the
// session lasts, and it is everywhere in web testing output: Set-Cookie
// headers, curl -b, a ";jsessionid=" rewritten into a URL. Seen live:
// one JVL run sent 85 different JSESSIONIDs in clear. Like the other
// keyword rules, a value is claimed only after a name that says what it
// is, here a well-known session cookie name, never on shape alone
// (session IDs look like any other hex or base64 run). The value must
// follow "=" directly, or be the quoted value of that quoted key in
// JSON or a dict, and must hold a digit and be 16+ characters, so a
// short or all-letter setting ("session=none") is left alone.
//
// JSESSIONIDSSO is Tomcat's single sign-on cookie; Drupal names its
// cookie "SESS" or "SSESS" plus 32 hex characters, and ASP adds 8
// letters to "ASPSESSIONID". Names ending in "_session" cover Laravel,
// CodeIgniter and Rails
// ("_myapp_session"). Flask's "session" cookie holds a signed token that
// jwtDetector or itsdangerousDetector already claim; such values are
// left to them, as bearerDetector does with JWTs.
var sessionCookieRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.])(?:jsessionid(?:sso)?|phpsessid|s?sess[0-9a-f]{32}|asp\.net_sessionid|aspsessionid[a-z]{8}|connect\.sid|sails\.sid|[a-z0-9_]*_session(?:[_-]?id)?|_?session(?:[_-]?(?:id|token))?|sessid|\.aspxauth|\.aspnetcore\.(?:session|cookies)|wordpress_(?:logged_in|sec)_[0-9a-f]+)(?:=|\t|["'][ \t]*:[ \t]*["'])([A-Za-z0-9%._~+/=!-]{16,})`)

// sessionCookieHARRe is the same names in a HAR export or a browser's
// cookie JSON, where the name is a value: {"name": "JSESSIONID",
// "value": "..."}, or a Postman environment's {"key": ..., "value": ...},
// with other members of the same object between them (cookie-export
// extensions sort the keys: "name", "path", ..., "value").
// sessionCookieRe also takes a tab after the name, the column layout of
// a curl -c / Netscape cookie jar. Names also cover Rails' _session_id,
// ASP.NET Core's .AspNetCore.Session/.Cookies, WordPress's
// wordpress_logged_in_<hash>, and session_token; a value may hold "!"
// (WebLogic appends "!<server id>" to its JSESSIONID).
var sessionCookieHARRe = regexp.MustCompile(`(?i)"(?:name|key)"[ \t]*:[ \t]*"(?:jsessionid(?:sso)?|phpsessid|s?sess[0-9a-f]{32}|asp\.net_sessionid|aspsessionid[a-z]{8}|connect\.sid|sails\.sid|[a-z0-9_]*_session(?:[_-]?id)?|_?session(?:[_-]?(?:id|token))?|sessid|\.aspxauth|\.aspnetcore\.(?:session|cookies)|wordpress_(?:logged_in|sec)_[0-9a-f]+)"[^{}]{0,400}?"value"[ \t]*:[ \t]*"([A-Za-z0-9%._~+/=!-]{16,})"`)

// csrfNames are the headers, cookies and form fields of the common web
// frameworks (Rails, Laravel, Django, Angular, ASP.NET) that hold a CSRF
// token. csrfTokenRe is one with its value next to it, csrfFieldRe one in
// an HTML form field or meta tag.
const csrfNames = `(?:x-)?(?:csrf|xsrf)[-_]?token|csrfmiddlewaretoken|__requestverificationtoken|authenticity_token`

var (
	csrfTokenRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.])(?:` + csrfNames + `)(?:=|\t|:[ \t]*|["'][ \t]*:[ \t]*["'])([a-z0-9%._~+/=!-]{20,})`)
	csrfFieldRe = regexp.MustCompile(`(?i)\bname=["'](?:` + csrfNames + `)["'][^<>]{0,200}?\b(?:value|content)=["']([a-z0-9%._~+/=!-]{20,})["']`)
	// amzTokenRe is an AWS session token as a request header or in a
	// presigned URL.
	amzTokenRe = regexp.MustCompile(`(?i)\bx-amz-security-token["']?[ \t]*[:=][ \t]*["']?([a-z0-9%+/=_-]{40,})`)
)

// slugRe matches a lower-case name of words joined by "-" or "_"
// ("wpscan-2024-12-13-scan01", "pentest_2024_run_0001"): a label a tool
// gave a session, not an ID. It must hold a letter: Amazon's
// "142-1234567-1234567" is an ID.
var slugRe = regexp.MustCompile(`^[a-z0-9]*[a-z][a-z0-9]*(?:[-_][a-z0-9]+){2,}$|^[a-z0-9]+(?:[-_][a-z0-9]+)*[-_][a-z0-9]*[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$`)

// uuidRe matches a UUID. slugRe matches a lower-case one too, but it is
// the most common session ID there is, not a label.
var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// itsdangerousValueRe is the value shape itsdangerousRe claims.
var itsdangerousValueRe = regexp.MustCompile(`^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,10}\.[A-Za-z0-9_-]{15,}$`)

type sessionCookieDetector struct{}

func (sessionCookieDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	matches := sessionCookieRe.FindAllStringSubmatchIndex(text, -1)
	matches = append(matches, sessionCookieHARRe.FindAllStringSubmatchIndex(text, -1)...)
	kinds := slices.Repeat([]string{"session"}, len(matches))
	var requestTokens []*regexp.Regexp
	if containsAny(text, "csrf", "CSRF", "Csrf", "xsrf", "XSRF", "Xsrf", "erificationToken", "verificationtoken", "authenticity_token") {
		requestTokens = append(requestTokens, csrfTokenRe, csrfFieldRe)
	}
	if containsAny(text, "mz-Security-Token", "mz-security-token") {
		requestTokens = append(requestTokens, amzTokenRe)
	}
	for _, re := range requestTokens {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			// Laravel's cookie ends in an escaped "=" that its header must
			// not have. Left outside, the same token serves both.
			for v := text[m[2]:m[3]]; ; v = text[m[2]:m[3]] {
				if strings.HasSuffix(v, "%3D") {
					m[3] -= 3
				} else if strings.HasSuffix(v, "=") {
					m[3]--
				} else {
					break
				}
			}
			matches = append(matches, m)
			if re == amzTokenRe {
				kinds = append(kinds, "aws-session")
			} else {
				kinds = append(kinds, "csrf")
			}
		}
	}
	for i, m := range matches {
		start, end := m[2], m[3]
		for end > start && text[end-1] == '.' {
			end-- // a sentence's full stop, not part of the value
		}
		val := text[start:end]
		if len(val) < 16 || !strings.ContainsAny(val, "0123456789") {
			continue
		}
		if tokenstore.IsSecretPlaceholder(val) || strings.HasPrefix(val, tokenstore.TokenJWTPrefix) {
			continue // already a token
		}
		if val[0] == '/' || val[0] == '~' || val[0] == '.' || slugRe.MatchString(val) && !uuidRe.MatchString(val) {
			continue // a path or a tool's session label, not an ID
		}
		if jwtRe.MatchString(val) || itsdangerousValueRe.MatchString(val) {
			continue // a signed token; its own detector claims it
		}
		d := simpleDetection(start, end, val, tokenstore.EntityBearerToken)
		d.Lookups[0].label = kinds[i]
		out = append(out, d)
	}
	return out, nil
}

// --- AWS access key ID -------------------------------------------------

// All eight of AWS's own documented unique-identifier prefixes for this
// ID shape, not just AKIA (long-term IAM user key) and ASIA
// (temporary/STS session key): AIDA (IAM user), AROA (IAM role, which shows
// up constantly in cloud recon via sts:AssumeRole/GetCallerIdentity),
// AIPA (EC2 instance profile, legacy), ANPA (managed policy), ANVA
// (policy version), APKA (public key). Same 16-char suffix shape for
// all eight.
var awsKeyRe = regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b`)

// awsSecretKeyKeywordRe covers the OTHER half of an AWS credential pair:
// awsKeyRe above only ever matches the key ID (AKIA/ASIA/...), never
// the secret access key that's always issued alongside it, which is the
// actual authentication material. The secret has no fixed prefix to
// anchor detection on the way the ID does: it's 40 characters of
// free-form base64-alphabet output, a shape common enough on its own
// (any base64-encoded hash or random token is the same length/charset)
// that matching it unconditionally would be a false-positive minefield.
// Same keyword-anchored-window technique as hashKeywordRe: only claim a
// 40-char base64-alphabet run when a secret-key-labeling keyword
// (aws_secret_access_key, AWS_SECRET_ACCESS_KEY, SecretAccessKey, "aws
// secret access key", aws_secret_key) appears shortly before it,
// covering AWS CLI credentials files, environment variable dumps,
// Terraform state/output, and IAM API JSON responses, which all label
// the value this way.
var awsSecretKeyKeywordRe = regexp.MustCompile(`(?i:aws_secret_access_key|aws secret access key|secretaccesskey|aws_secret_key|aws secret key)(?:.|[\n\r]){0,40}?\b([A-Za-z0-9/+]{40})\b`)

// awsKeyDetector covers both halves of an AWS credential pair under one
// "cloud.aws" category (matching how a real credential pair is always
// handled together, not toggled independently): the key ID via awsKeyRe
// and the secret access key via awsSecretKeyKeywordRe.
type awsKeyDetector struct{}

func (awsKeyDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range awsKeyRe.FindAllStringIndex(text, -1) {
		val := text[loc[0]:loc[1]]
		if tokenstore.IsKeyPlaceholder(tokenstore.EntityAWSKey, val, tokenstore.TokenAWSKeyPrefix) {
			continue // already a token
		}
		out = append(out, simpleDetection(loc[0], loc[1], val, tokenstore.EntityAWSKey))
	}
	for _, m := range awsSecretKeyKeywordRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		val := text[start:end]
		if strings.HasPrefix(val, tokenstore.TokenAWSSecretKeyPrefix) {
			continue // already a token
		}
		out = append(out, simpleDetection(start, end, val, tokenstore.EntityAWSSecretKey))
	}
	return out, nil
}

// --- Password hashes (MD5/NTLM/SHA-1/SHA-256) --------------------------
//
// Bare hex-length-only hash detection is a genuine gap for pentest work
// (hash dumps from Mimikatz/secretsdump/hashcat are
// directly-crackable-credential artifacts) but also a genuine
// false-positive trap if done naively: a 40-char hex string is EXACTLY
// the shape of a git commit SHA, which appears constantly in completely
// unremarkable tool output (git log, git blame, commit URLs, CI logs).
// Uses the same keyword-anchored-gate technique already used for
// itsdangerousRe/snykRe: hashKeywordRe only claims a value when a
// hash-type keyword (ntlm, md5, sha1, sha256, "nt hash", "lm hash",
// "password hash") appears within a tight window before it. An
// ordinary git SHA or file checksum with no such label nearby is
// deliberately left untouched.
//
// Longest length alternative listed first so a 64-char SHA-256 isn't
// mis-matched as just its own first-32-chars MD5-shaped prefix (RE2 has
// no backreferences/lookaround, so this needs the length ordering to be
// explicit rather than relying on a possessive/atomic quantifier).
//
// Each keyword is individually \b-wrapped: without it, "sha256" matches
// as a bare substring of "sha256sum"/"md5sum", the completely ordinary
// file-integrity-checksum commands (`sha256sum file.tar.gz`), not a
// password hash at all. \b requires a real word-boundary transition,
// which "256sum" (all word characters, no break) never has, so
// word-wrapping excludes the checksum-command case while still matching
// "SHA256:" / "sha256 hash" (":" and " " are non-word characters, so the
// boundary is genuinely there).
//
// "sha256"/"sha-256" is deliberately NOT a trigger keyword at all: even
// word-boundary-wrapped, it's still too overloaded with legitimate
// non-password meanings that use the exact same "sha256:<64 hex>" shape
// (e.g. "docker image sha256:e3b0c442..." is an ordinary image digest,
// not a credential). Real AD/Windows password
// hashes practically never get labeled "SHA256" anyway (NTLM/LM/MD5/
// SHA-1 are what actually shows up in credential-dump contexts), so
// dropping it loses effectively no real coverage. A SHA-256-length
// value under a genuinely unambiguous label ("password hash: <64
// hex>") is still caught via the "password hash"/"hashed password"
// keywords below; only the bare, overloaded "sha256" trigger is gone.
// The 0,80 window (previously 0,20) was widened after confirming it
// missed a genuinely common real-world shape: a descriptive header line
// followed by the actual "username:hash" dump line, e.g.
// "NTLM hashes found:\nadmin:aad3b435b51404eeaad3b435b51404ee". The
// gap from the keyword to the hash there is ~21 chars, just over the
// old window. 80 comfortably covers a header line's remaining text plus
// a following line's username/RID prefix, while staying lazy (0,80?)
// so it still only ever claims the CLOSEST hex-shaped match after the
// keyword. A keyword mention with no genuinely nearby hash still
// leaves ordinary distant hex content (a git SHA later in the same
// paragraph, say) untouched, matching TestPasswordHash_NoKeywordNoMatch.
var hashKeywordRe = regexp.MustCompile(`(?i:\bntlm\b|\bnt hash\b|\blm hash\b|\bmd5\b|\bsha-?1\b|\bpassword hash\b|\bhashed password\b)(?:.|[\n\r]){0,80}?\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b`)

// secretsdumpPairRe matches the LM:NT hash pair from Impacket
// secretsdump.py / pwdump-style output:
// "user:rid:LMHASH:NTHASH:::". No keyword anchoring needed here: the
// trailing triple-colon is distinctive enough on its own (virtually
// nothing else produces this exact "32hex:32hex:::" shape), the same
// reasoning as awsKeyRe needing no extra context beyond its own
// prefix+length.
var secretsdumpPairRe = regexp.MustCompile(`\b([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::`)

// lmNTPairRe is the LM:NT pair on its own, as pass-the-hash tools take
// it ("aad3b435...:8846f7ea..."): two 32-hex halves joined by one colon
// is a Windows hash pair, not a checksum.
var lmNTPairRe = regexp.MustCompile(`\b([0-9a-fA-F]{32}):([0-9a-fA-F]{32})\b`)

// hashFlagRe is an NT hash given to a pass-the-hash flag: netexec and
// evil-winrm "-H <NT>", Impacket "-hashes [LM]:NT".
var hashFlagRe = regexp.MustCompile(`(?:^|\s)(?:-H|-hashes|--hashes)[ =]+['"]?(?:[0-9a-fA-F]{32})?:?([0-9a-fA-F]{32})\b`)

// domainUserHashRe is an NT hash after "DOMAIN\user:", as netexec prints
// a hash login ("ACME\Administrator:8846f7ea... (Pwn3d!)").
var domainUserHashRe = regexp.MustCompile(`\b[A-Za-z0-9._-]+\\[A-Za-z0-9._$-]+:([0-9a-fA-F]{32})\b`)

// netNTLMv2Re is a NetNTLMv2 response as Responder and hashcat write it
// ("user::DOMAIN:<16 hex challenge>:<32 hex NTProofStr>:<hex blob>");
// netNTLMv1Re is the v1 form ("user::DOMAIN:<48 hex>:<48 hex>:<16 hex>").
// Both crack offline to the password. The proof and blob (v2) or the two
// responses (v1) are replaced; the "::" between user and domain is what
// sets the line apart. The user name stays, as it does for secretsdump
// (see machineAccountSecretsdumpRe).
var (
	netNTLMv2Re = regexp.MustCompile(`[^\s:]::[^\s:]*:[0-9a-fA-F]{16}:([0-9a-fA-F]{32}):([0-9a-fA-F]{32,})\b`)
	netNTLMv1Re = regexp.MustCompile(`[^\s:]::[^\s:]*:([0-9a-fA-F]{48}):([0-9a-fA-F]{48}):[0-9a-fA-F]{16}\b`)
)

// cryptHashRe is a salted crypt(3)-style password hash, as found in
// /etc/shadow and application databases: bcrypt ("$2b$12$" + 53),
// md5/sha256/sha512-crypt ("$1$", "$5$", "$6$", optionally with
// "rounds=N$"), yescrypt ("$y$") and Argon2 ("$argon2id$v=19$m=...").
// Each prefix is a fixed format marker, so no keyword is needed.
var cryptHashRe = regexp.MustCompile(`\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}` +
	`|\$[156]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22,86}` +
	`|\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}` +
	`|\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}` + // Apache htpasswd
	`|\$[PH]\$[./A-Za-z0-9]{31}` + // phpass: WordPress, phpBB
	`|\$[89]\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}` + // Cisco's types 8 and 9
	`|SCRAM-SHA-(?:1|256)\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+` + // PostgreSQL
	`|\$krb5(?:tgs|asrep|pa)\$[^\s'"]{30,}` + // Kerberoast, AS-REP roast
	`|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+`)

// dcc2HashRe is a cached domain login, "$DCC2$10240#user#<hash>"; the
// user name stays. mysqlHashRe is MySQL's "*" + 40 upper-case hex after a
// ":", a "'" or a table's "|". mssqlHashRe is SQL Server's: a version,
// a 4-byte salt and a SHA-1 (2005) or SHA-512 (2012).
var (
	dcc2HashRe  = regexp.MustCompile(`\$DCC2\$\d+#[^#\s]+#([0-9a-fA-F]{32})\b`)
	mssqlHashRe = regexp.MustCompile(`\b(0x0100[0-9A-Fa-f]{48}|0x0200[0-9A-Fa-f]{136})\b`)
	mysqlHashRe = regexp.MustCompile(`[:'"|][ \t]*(\*[0-9A-F]{40})\b`)
)

type hashDetector struct{}

func (hashDetector) Detect(text string) ([]Detection, error) {
	out := userHashes(text)
	claim := func(start, end int) {
		val := text[start:end]
		if strings.HasPrefix(val, tokenstore.TokenPasswordHashPrefix) {
			return // already a token
		}
		out = append(out, simpleDetection(start, end, val, tokenstore.EntityPasswordHash))
	}
	hexes := hexLines(text, 32) // where most of these can match
	for _, re := range []*regexp.Regexp{dcc2HashRe, mysqlHashRe, mssqlHashRe} {
		for _, m := range matchLines(re, text, hexes) {
			claim(m[2], m[3])
		}
	}
	if len(hexes) > 0 {
		for _, m := range hashKeywordRe.FindAllStringSubmatchIndex(text, -1) { // over more lines
			claim(m[2], m[3])
		}
	}
	if containsAny(text, "hash", "Hash", "HASH") {
		for _, m := range matchLines(passwordHashKeyRe, text, linesWith(lowerASCII(text), "hash")) {
			if isHashValue(text[m[2]:m[3]]) {
				claim(m[2], m[3])
			}
		}
	}
	for _, m := range matchLines(secretsdumpPairRe, text, hexes) {
		claim(m[2], m[3]) // LM hash
		claim(m[4], m[5]) // NT hash
	}
	for _, m := range matchLines(lmNTPairRe, text, hexes) {
		claim(m[2], m[3])
		claim(m[4], m[5])
	}
	for _, re := range []*regexp.Regexp{hashFlagRe, domainUserHashRe} {
		for _, m := range matchLines(re, text, hexes) {
			claim(m[2], m[3])
		}
	}
	for _, sp := range hashFormSpans(text) {
		claim(sp[0], sp[1])
	}
	// A cracked password, as hashcat --show and its potfile write it
	// after the hash ("<hash>:<password>"): the rest of the line.
	cracked := func(end int) {
		if end < len(text) && text[end] == ':' {
			i, j := end+1, end+1
			for j < len(text) && text[j] != '\n' && text[j] != '\r' {
				j++
			}
			if j > i {
				out = append(out, simpleDetection(i, j, text[i:j], tokenstore.EntityPassword))
			}
		}
	}
	if strings.Contains(text, "::") {
		for _, re := range []*regexp.Regexp{netNTLMv2Re, netNTLMv1Re} {
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				claim(m[2], m[3])
				claim(m[4], m[5])
				// Nothing follows a response but a cracked password.
				cracked(m[1])
			}
		}
	}
	if strings.Contains(text, "$") {
		for _, loc := range cryptHashRe.FindAllStringIndex(text, -1) {
			claim(loc[0], loc[1])
			// Only for a hash that starts its line: in /etc/shadow
			// ("root:$6$...:19000:0:...") the fields after it are not one.
			if loc[0] == 0 || text[loc[0]-1] == '\n' {
				cracked(loc[1])
			}
		}
	}
	if strings.Contains(text, ":") {
		for _, m := range crackedHexHashRe.FindAllStringSubmatchIndex(text, -1) {
			if lmNTPairRe.MatchString(text[m[2]:min(len(text), m[2]+65)]) {
				continue // an LM:NT pair, claimed above, not a cracked password
			}
			claim(m[2], m[3])
			cracked(m[3])
		}
	}
	if len(text) > 44 {
		for _, m := range crackedSHA1Re.FindAllStringSubmatchIndex(text, -1) {
			if v := text[m[4]:m[5]]; knownValueEligible(v) && !fileNameRe.MatchString(v) {
				claim(m[2], m[3])
				cracked(m[3])
			}
		}
	}
	return out, nil
}

// crackedHexHashRe is a line of hashcat --show output or of its potfile
// for an NT or MD5 hash: the hash, a ":" and the cracked password. The
// 32 hex digits alone could be anything; the line shape is what marks
// them as a hash.
var crackedHexHashRe = regexp.MustCompile(`(?m)^([0-9a-fA-F]{32}):[^\r\n]`)

// crackedSHA1Re is the same for a SHA-1 hash. Forty hex digits are a git
// commit too, and "<commit>:<file>" is how git names a file in one, so what
// follows has to look like a password.
var crackedSHA1Re = regexp.MustCompile(`(?m)^([0-9a-fA-F]{40}):([^\s:/]{4,128})\r?$`)

var fileNameRe = regexp.MustCompile(`^[\w-]+(?:\.[A-Za-z][A-Za-z0-9]{0,9})+$`)

// passwordHashKeyRe is a field that holds a password's hash.
var passwordHashKeyRe = regexp.MustCompile(`(?i)(?:password|passwd|pwd)_?hash["']?[ \t]*(?:=>|[:=])[ \t]*["']?([^\s"'` + "`" + `,;(){}\[\]<>]{16,300})`)

// isHashValue reports whether the value of such a field is a hash, not a
// name in code.
func isHashValue(v string) bool {
	if strings.HasPrefix(v, "$") && strings.Count(v, "$") < 3 {
		return false // a variable
	}
	digits := strings.Count(strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return '0'
		}
		return r
	}, v), "0")
	if digits < 3 {
		return false
	}
	return strings.ContainsAny(v, "$+/=") || strings.Trim(v, "0123456789abcdefABCDEF") == "" || len(v) >= 24 && digits >= 4
}

// --- AD machine account name (secretsdump.py/pwdump line shape) --------

// machineAccountSecretsdumpRe matches a $-suffixed AD machine/computer
// account name in the same secretsdump.py/pwdump line shape
// secretsdumpPairRe already matches for the hash pair on that same line
// -- "MACHINE$:1000:LMHASH:NTHASH:::". Restructured from the reference
// tool's lookahead-based pattern into a full-line-shape match with a
// capture group, since RE2 has no lookaround -- same restructuring
// secretsdumpPairRe itself needed. Deliberately narrow: ONLY $-suffixed
// names (a hard, unambiguous AD naming convention), never the ordinary
// human usernames that can appear in the exact same line shape
// ("jdoe:1105:...:::") -- those are prose-shaped free text, the same
// deferred general-NER problem as any other name, not something a
// structural regex can safely claim.
var machineAccountSecretsdumpRe = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_-]{0,30}\$):\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::`)

var adMachineAccountDetector = capturedMatchDetector{machineAccountSecretsdumpRe, tokenstore.EntityADMachineAccount, tokenstore.TokenADMachineAccountPrefix}

// --- Group Policy Preferences cpassword ---------------------------------

// gppCPasswordRe matches a Group Policy Preferences "cpassword" XML
// attribute value -- a base64, AES-256-CBC "encrypted" password that is,
// in practice, exactly as sensitive as a plaintext one: Microsoft
// published the fixed AES key used for EVERY GPP cpassword value in
// the MS-GPPREF specification, so any real GPP-password-cracking tool (Get-GPPPassword.ps1,
// gpp-decrypt, etc.) decrypts it directly with that same published key.
// The "cpassword=" attribute name itself is distinctive enough alone
// (a fixed, literal XML attribute name that appears in exactly this one
// context -- Groups.xml/ScheduledTasks.xml/Services.xml and nowhere
// else) that no additional keyword gate is needed, same reasoning as
// secretsdumpPairRe's trailing triple-colon needing no keyword either.
var gppCPasswordRe = regexp.MustCompile(`(?i)\bcpassword\s*=\s*"([A-Za-z0-9+/]{16,}={0,2})"`)

var gppCPasswordDetector = capturedMatchDetector{gppCPasswordRe, tokenstore.EntityGPPCPassword, tokenstore.TokenGPPCPasswordPrefix}

// --- Labeled plaintext password -------------------------------------------

// passwordKeyRe matches a password-like key and the separator after it,
// ending exactly where the value starts: password / passwd / passphrase /
// pwd as a whole word, optionally with a prefix ("DB_PASSWORD",
// camelCase "dbPassword"), optionally quoted (JSON, YAML), then ":", "="
// or "=>". "pass" counts only with a prefix ("DB_PASS", "dbPass"): on its
// own it is an ordinary English word ("first pass: ...").
// Run-together names in one case count too ("PGPASSWORD", "MYSQL_PWD",
// "rootpassword"), since that is how the common environment variables
// are spelled.
//
// Requiring the separator right after the key is what keeps prose out:
// "the password is weak", "[sudo] password for kali:", and keys that
// merely contain the word ("password_hash:", "min_password_length =")
// never match. A real password has no shape of its own, so the label is
// the only signal there is; this is the same keyword-anchoring as
// bareCredentialKeywordRe, minus that detector's 20+ char / digit value
// rule, which a human-chosen password ("Example@123") would never meet.
var passwordKeyRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:(?:[A-Za-z0-9]+[_-])*(?i:password|passwd|passphrase|pwd)|(?:[A-Za-z0-9]+[_-])+(?i:pass)|[a-z0-9]+(?:Password|Passwd|Passphrase|Pwd|Pass)|[A-Z0-9]+(?:PASSWORD|PASSWD|PWD)|[a-z0-9]+(?:password|passwd))["']?[ \t]*(?:=>|[:=])[ \t]*`)

// passwordNonValues are values that sit next to a password key without
// being a password: schema/type names (an OpenAPI example's
// "password": "string"), nulls and flags, and redaction markers.
var passwordNonValues = map[string]bool{
	"string": true, "str": true, "text": true, "password": true, "passwd": true, "pwd": true,
	"secret": true, "null": true, "nil": true, "none": true, "undefined": true,
	"true": true, "false": true, "required": true, "optional": true, "hidden": true,
	"redacted": true, "masked": true, "empty": true,
}

// passwordCodeIdentRe is an unquoted value that is a code reference, not
// a literal: an identifier or dotted path with no digits ("None",
// "password", "args.password", "settings.DB_PASSWORD"). A real password
// written unquoted next to the key in code or config essentially always
// has a digit or a symbol in it; one that is plain letters is the known,
// accepted miss here, since in code it is far more often a variable.
var passwordCodeIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z_]*(?:\.[A-Za-z_][A-Za-z_]*)*$`)

// dottedCallRe is a call on a dotted path, whose names may hold digits:
// "base64.b64decode(".
var dottedCallRe = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\(`)

// isPasswordCode reports whether the unquoted val is code that gives a
// password: a name, or a name with a call, an index or a block behind it
// ("getpass()", "os.environ[...]", "{...}"). A name has no digits or
// symbols, so "Winter2025!(x" is a password.
func isPasswordCode(val string) bool {
	i := strings.IndexAny(val, "([{")
	if i < 0 {
		return passwordCodeIdentRe.MatchString(val)
	}
	if i == 0 {
		return true // "{...}", "[]byte(x)", "(char*)p"
	}
	if name := val[:i]; !passwordCodeIdentRe.MatchString(name) && !dottedCallRe.MatchString(val) {
		return false
	}
	// After the closing bracket code goes on with an operator, if at all:
	// "Win(ter)2025!" is no call.
	depth := 0
	for ; i < len(val); i++ {
		switch val[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
			if depth == 0 {
				return strings.IndexByte(".:?=+-*/|%", val[i]) >= 0
			}
		}
	}
	return true
}

// passwdLineRe is the start of a line of a passwd file or a dump.
var passwdLineRe = regexp.MustCompile(`^(?:\d+:)?[^\s:]{1,100}:(?:[^\s:]*:)?\d{1,10}:(?:\d*:|[0-9a-fA-F]{32}:)`)

type passwordDetector struct{}

func (passwordDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, m := range matchLines(passwordKeyRe, text, linesWith(lowerASCII(text), "pass", "pwd")) {
		start, end, ok := passwordValueSpan(text, joinedString(text, m[1]))
		if !ok || strings.HasPrefix(text[start:end], `{\"`) {
			continue // the second is JSON in a string: LAPS; see passwordForms
		}
		if strings.HasSuffix(text[m[0]:m[1]], "passwd:") && passwdLineRe.MatchString(text[start:end]) {
			continue // a line grep found in the file of that name; see crackedPasswords
		}
		out = append(out, simpleDetection(start, end, text[start:end], tokenstore.EntityPassword))
	}
	for _, find := range unlabelledPasswords {
		for _, s := range find(text) {
			d := simpleDetection(s[0], s[1], text[s[0]:s[1]], tokenstore.EntityPassword)
			d.exact = true
			out = append(out, d)
		}
	}
	return out, nil
}

// maxPasswordBytes is where passwordValueSpan stops reading: past the 200
// characters a password may have, each of up to 4 bytes and a backslash.
const maxPasswordBytes = 1000

var escapedEntityRe = regexp.MustCompile(`^` + viewEntity)

// passwordValueSpan returns the value that starts at pos (right after a
// passwordKeyRe match), or ok=false when what's there isn't a literal
// password (see passwordNonValues, passwordCodeIdentRe and the
// placeholder checks below).
func passwordValueSpan(text string, pos int) (start, end int, ok bool) {
	if pos >= len(text) {
		return 0, 0, false
	}
	if escapedEntityRe.MatchString(text[pos:min(len(text), pos+24)]) {
		return 0, 0, false // a quote; the unescaped view has the value behind it
	}
	quoted := false
	switch q := text[pos]; q {
	case '"', '\'', '`':
		// Quoted: the value is everything up to the matching quote on
		// the same line, so spaces and separators inside are kept.
		quoted = true
		start = pos + 1
		end = start
		for end < len(text) && end-start <= maxPasswordBytes && text[end] != q && text[end] != '\n' {
			if text[end] == '\\' && end+1 < len(text) {
				end++
			}
			end++
		}
		if end >= len(text) || text[end] != q {
			return 0, 0, false // unterminated: not a literal we can trust
		}
	default:
		// Unquoted: up to whitespace or a character that ends a value in
		// config, URL query and command-line syntax. A bracket opened in
		// the value may be closed in it: "P@ss(word)1".
		start = pos
		end = start
		var open []byte
	scan:
		for end < len(text) && end-start <= maxPasswordBytes {
			switch c := text[end]; c {
			case ' ', '\t', '\r', '\n', '"', '\'', '`', ',', ';', '&', '<', '>':
				break scan
			case '(':
				open = append(open, ')')
			case '[':
				open = append(open, ']')
			case '{':
				open = append(open, '}')
			case ')', ']', '}':
				if len(open) == 0 || open[len(open)-1] != c {
					break scan
				}
				open = open[:len(open)-1]
			}
			end++
		}
		end = valueEnd(text, start, end)
	}
	val := text[start:end]
	n := utf8.RuneCountInString(val)
	if n < 4 || n > 200 {
		return 0, 0, false
	}
	if strings.HasPrefix(val, tokenstore.TokenPasswordPrefix) || passwordNonValues[strings.ToLower(val)] {
		return 0, 0, false
	}
	if isPasswordPlaceholder(val) {
		return 0, 0, false
	}
	if !quoted && (isPasswordCode(val) || isMemberName(val)) {
		return 0, 0, false // a variable, call or index expression, not a literal
	}
	return start, end, true
}

// isSlashPassword reports whether val, which starts with a "/", is no path:
// it has no other "/", and both a digit and a symbol that names of files do
// not have.
func isSlashPassword(val string) bool {
	return len(val) >= 6 && !strings.Contains(val[1:], "/") && strings.ContainsAny(val, "0123456789") && strongRe.MatchString(val) &&
		!strings.ContainsAny(val, `[](){}\|`) && !queryRe.MatchString(val) && !variableRe.MatchString(val[1:])
}

// queryRe is the start of a query: "/reset?token=".
var queryRe = regexp.MustCompile(`\?[\w.-]*=`)

// isPasswordPlaceholder reports a value that stands in for a password
// rather than being one: a mask ("********", "xxxx"), a template or
// variable reference ("${DB_PASS}", "{{ vault_pw }}", "$PASS",
// "%PASS%", "%(pw)s", "<password>"), or a filesystem path, which is what
// "PWD=" holds in any environment dump.
func isPasswordPlaceholder(val string) bool {
	if strings.Trim(val, val[:1]) == "" {
		return true // one repeated character
	}
	if len(val) > 3 && isASCIILetter(val[0]) && val[1:3] == `:\` && isASCIILetter(val[3]) {
		return true // "C:\Users\bob"
	}
	switch {
	case strings.Contains(val, "${"), strings.Contains(val, "{{"), strings.Contains(val, "%("),
		strings.Contains(val, "$("),
		strings.HasPrefix(val, "$"),
		strings.HasPrefix(val, "%") && strings.HasSuffix(val, "%"),
		strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">"),
		strings.HasPrefix(val, "/") && !isSlashPassword(val), strings.HasPrefix(val, "~/"),
		strings.HasPrefix(val, "./"), strings.HasPrefix(val, "../"):
		return true
	}
	return false
}

// --- PEM private key block --------------------------------------------

// Matches the whole armored block, any key type (RSA/EC/DSA/OPENSSH/
// generic). RE2 has no backreferences, so the BEGIN and END labels can't
// be required to match each other exactly; over-matching a block whose
// labels happen to differ is safe (still redacts real key material); it
// just can't be expressed as a single precise regex.
//
// The second form is a block with no END line, cut off by head, a page
// limit or an agent's own truncation: the header lines and base64 lines
// after BEGIN, each perhaps behind a line number.
//
// The markers are found in one pass each and paired in code (see
// pemBlocks): one pattern for the whole block searches to the end of the
// text for an END again from every BEGIN that has none.
var (
	pemBeginRe  = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemEndRe    = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemCutOffRe = regexp.MustCompile(`^(?:(?:\s|\\[rn])+(?:\d+[ \t]*[→|:]?[ \t]*)?(?:(?:(?:Proc-Type|DEK-Info|Version|Comment): [^\r\n\\]*)|[A-Za-z0-9+/=]{16,}|\d+[→|:]?)?)+`)
)

// pemBlocks returns the [start, end) span of each key block: a BEGIN
// marker up to the next END, or, with no END after it, up to where the
// key's own lines stop.
func pemBlocks(text string) (out [][2]int) {
	begins := pemBeginRe.FindAllStringIndex(text, -1)
	if begins == nil {
		return nil
	}
	ends := pemEndRe.FindAllStringIndex(text, -1)
	last := 0
	for _, b := range begins {
		if b[0] < last {
			continue // inside the block before
		}
		for len(ends) > 0 && ends[0][0] < b[1] {
			ends = ends[1:]
		}
		switch {
		case len(ends) > 0:
			last = ends[0][1]
		default:
			loc := pemCutOffRe.FindStringIndex(text[b[1]:])
			if loc == nil {
				continue
			}
			last = b[1] + loc[1]
		}
		out = append(out, [2]int{b[0], last})
	}
	return out
}

// ppkKeyRe is the private half of a PuTTY key file.
var ppkKeyRe = regexp.MustCompile(`\bPrivate-Lines: \d+\s+((?:[A-Za-z0-9+/=]{16,}\r?\n)*[A-Za-z0-9+/=]{16,})`)

// pemKeyBodyRe finds key material: a run of 40+ base64 characters. A
// real key's body is base64 in lines of 64, so every real block has one,
// whether written plainly, with escaped "\n"s, or split across
// concatenated strings. Code that builds a key between the two markers
// ("-----BEGIN RSA PRIVATE KEY-----\n";return(t+=e.wordwrap(this.get
// PrivateBaseKeyB64())..."-----END RSA PRIVATE KEY-----", found in JS
// bundles) has none, and holds nothing to protect.
var pemKeyBodyRe = regexp.MustCompile(`[A-Za-z0-9+/=]{40}`)

type pemKeyDetector struct{}

func (pemKeyDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range pemBlocks(text) {
		val := text[loc[0]:loc[1]]
		if strings.Contains(val, "REDACTED PRIVATE KEY") {
			continue // already a token
		}
		if !pemKeyBodyRe.MatchString(val) {
			continue // no key material between the markers: code that builds a key, not a key
		}
		out = append(out, simpleDetection(loc[0], loc[1], val, tokenstore.EntityPEMKey))
	}
	for _, m := range ppkKeyRe.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, simpleDetection(m[2], m[3], text[m[2]:m[3]], tokenstore.EntityPEMKey))
	}
	return out, nil
}

// --- MAC address ---------------------------------------------------------

// macRunRe is a row of pairs, and maybe the line break it goes on after, as
// openssl prints long ones.
var macRunRe = regexp.MustCompile(`\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5,}\b(?::[ \t]*(?:\r?\n|$))?`)

// colonPairs returns the addresses among the rows of pairs in text. A row of
// 16 or more is a fingerprint, a key or a serial number. In a row of seven the
// first pair may be the number of a line or the type of a DHCP client.
func colonPairs(text string) (out [][2]int) {
	goesOn := -1 // where a row that a line break cuts goes on
	for _, loc := range macRunRe.FindAllStringIndex(text, -1) {
		start, row := loc[0], strings.TrimRight(text[loc[0]:loc[1]], " \t\r\n:")
		before := goesOn >= 0 && strings.TrimLeft(text[goesOn:start], " \t") == ""
		cut := loc[1] > start+len(row)+1 || loc[1] == len(text) && loc[1] > start+len(row)
		goesOn = -1
		n := (len(row) + 1) / 3
		if cut && (before || n >= 10) {
			goesOn = loc[1]
		}
		if n >= 16 || before || goesOn >= 0 {
			continue
		}
		if n == 7 && pairBeforeMACRe.MatchString(row) && (row[0] == '0' || start == 0 || strings.IndexByte("\n:-", text[start-1]) >= 0) {
			start, row = start+3, row[3:]
		}
		for ; len(row) >= 17; start, row = start+18, row[min(len(row), 18):] {
			out = append(out, [2]int{start, start + 17})
		}
	}
	return out
}

var pairBeforeMACRe = regexp.MustCompile(`^(?:01|[1-9][0-9]):`)

type macDetector struct{}

func (macDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	add := func(start, end int, needsCue bool) {
		written := text[start:end]
		mac, ok := canonicalMAC(written)
		if !ok || strings.HasPrefix(mac, tokenstore.TokenMACPrefix) {
			return // broadcast, all zeros, or a token already
		}
		d := Detection{
			Start: start, End: end,
			// All spellings of one address share a token, which is
			// written the way the address was; see detokenizeMACs.
			Lookups:           []lookup{{Real: mac, Type: tokenstore.EntityMAC}},
			PreserveIfUnknown: needsCue && !macCueRe.MatchString(lineAround(text, start, end, 80)),
		}
		if written != mac {
			d.Format = func(tokens []string) string { return writeMACLike(tokens[0], written) }
		}
		out = append(out, d)
	}
	for _, loc := range colonPairs(text) {
		add(loc[0], loc[1], false)
	}
	out = append(out, shortMACs(text)...)
	for _, loc := range dashedMACRe.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && text[loc[0]-1] == '-' || loc[1] < len(text) && text[loc[1]] == '-' {
			continue // a longer run: a fingerprint, a serial number
		}
		// Digits alone may be a date and time.
		add(loc[0], loc[1], strings.Trim(text[loc[0]:loc[1]], "0123456789-") == "")
	}
	for _, loc := range ciscoMACRe.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && text[loc[0]-1] == '.' || loc[1]+1 < len(text) && text[loc[1]] == '.' && isAlnumByte(text[loc[1]+1]) {
			continue
		}
		add(loc[0], loc[1], true) // the shape of many numbers in tables
	}
	return out, nil
}

// shortMACRe is what macOS and BSD print: no leading zeros.
var shortMACRe = regexp.MustCompile(`[0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5}`)

// shortMACCueRe is what stands before one in "arp -a" and ifconfig.
var shortMACCueRe = regexp.MustCompile(`(?i)\b(?:at|ether)[ \t]+$`)

func shortMACs(text string) (out []Detection) {
	if !strings.Contains(text, ":") {
		return nil
	}
	for _, loc := range shortMACRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		written := text[start:end]
		if len(written) == 17 || !standsAsShortMAC(text, start, end) {
			continue // colonPairs has the full ones
		}
		mac, ok := canonicalMAC(written)
		if !ok || strings.HasPrefix(mac, tokenstore.TokenMACPrefix) {
			continue
		}
		d := simpleDetection(start, end, mac, tokenstore.EntityMAC)
		d.Format = func(tokens []string) string { return writeMACLike(tokens[0], written) }
		if writeMACLike(mac, written) != written {
			// Only some zeros left out: it would not come back like that.
			d.Lookups = append(d.Lookups, lookup{Real: written, Type: tokenstore.EntityCustomBlock, label: "mac"})
			d.Format = func(tokens []string) string { return tokens[1] }
		}
		// Digits alone may be a time or a ratio, letters alone a list.
		if strings.Trim(written, "0123456789:") == "" || strings.Trim(written, "abcdefABCDEF:") == "" {
			d.PreserveIfUnknown = !shortMACCueRe.MatchString(text[max(0, start-12):start])
		}
		out = append(out, d)
	}
	return out
}

// standsAsShortMAC reports whether nothing next to text[start:end] makes it
// a part of something longer, an IPv6 address or a fingerprint.
func standsAsShortMAC(text string, start, end int) bool {
	if start > 0 && (text[start-1] == ':' || isAlnumByte(text[start-1]) && !afterEscape(text, start)) {
		return false
	}
	return end == len(text) || text[end] != ':' && !isAlnumByte(text[end])
}

// dashedMACRe is Windows' form, ciscoMACRe that of Cisco's devices.
var (
	dashedMACRe = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}\b`)
	ciscoMACRe  = regexp.MustCompile(`\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b`)
	macCueRe    = regexp.MustCompile(`(?i)\b(?:mac|arpa?|(?:hw|hardware|physical|ethernet)[ -]?addr(?:ess)?|address is)\b`)
)

// lineAround returns text[start:end] with up to n bytes of its own line on
// each side.
func lineAround(text string, start, end, n int) string {
	after := text[end:min(len(text), end+n)]
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after = after[:i]
	}
	return lineBefore(text, start, n) + text[start:end] + after
}

// canonicalMAC returns a MAC address in lower case with colons, and false
// for the broadcast and all-zero ones, which name no device.
func canonicalMAC(written string) (string, bool) {
	if len(written) < 17 && strings.Count(written, ":") == 5 {
		groups := strings.Split(written, ":")
		for i, g := range groups {
			if len(g) == 1 {
				groups[i] = "0" + g
			}
		}
		written = strings.Join(groups, "")
	}
	digits := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(written))
	if len(digits) != 12 || strings.Trim(digits, "0") == "" || strings.Trim(digits, "f") == "" {
		return "", false
	}
	return digits[0:2] + ":" + digits[2:4] + ":" + digits[4:6] + ":" + digits[6:8] + ":" + digits[8:10] + ":" + digits[10:12], true
}

// writeMACLike writes the canonical address mac with the separators and
// the letter case of like.
func writeMACLike(mac, like string) string {
	switch {
	case strings.Contains(like, "-"):
		mac = strings.ReplaceAll(mac, ":", "-")
	case strings.Contains(like, "."):
		d := strings.ReplaceAll(mac, ":", "")
		mac = d[:4] + "." + d[4:8] + "." + d[8:]
	case len(like) < len(mac): // without leading zeros
		groups := strings.Split(mac, ":")
		for i, g := range groups {
			if g[0] == '0' {
				groups[i] = g[1:]
			}
		}
		mac = strings.Join(groups, ":")
	}
	if like != strings.ToLower(like) && like == strings.ToUpper(like) {
		return strings.ToUpper(mac)
	}
	return mac
}

// --- Aadhaar (Indian national ID) ---------------------------------------

// Matches a bare 12-digit run, or the common 4-4-4 space-grouped display
// form. \b on both ends means this can never match a 12-digit substring
// carved out of a longer digit run (there's no word/non-word transition
// between two digits for \b to anchor on there); see the doc comment on
// verhoeffValid for why the checksum gate matters beyond this shape check.
var aadhaarRe = regexp.MustCompile(`\b\d{4}[ \x{00A0}]\d{4}[ \x{00A0}]\d{4}\b|\b\d{4}-\d{4}-\d{4}\b|\b\d{12}\b`)

type aadhaarDetector struct{}

func (aadhaarDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range aadhaarRe.FindAllStringIndex(text, -1) {
		val := text[loc[0]:loc[1]]
		digits := strings.NewReplacer(" ", "", "\u00a0", "", "-", "").Replace(val)
		if digits[0] == '0' || digits[0] == '1' {
			continue // real Aadhaar numbers never start 0 or 1 (UIDAI); "0000" is also this tool's own token range
		}
		if isDegenerateDigitRun(digits) {
			continue // e.g. "000000000000" or "123456789012", never a real Aadhaar
		}
		if !verhoeffValid(digits) {
			continue
		}
		// Keyed by the canonical 4-4-4 spaced form (UIDAI's own display
		// convention) rather than the exact matched text, so a
		// continuous and a spaced mention of the SAME number share one
		// token, the same principle as lowercasing a domain before using it
		// as the store key.
		// Twelve digits in a row are more often an account number, a
		// timestamp or an id.
		if len(val) == 12 && !aadhaarCueRe.MatchString(text[max(0, loc[0]-200):loc[0]]) {
			continue
		}
		out = append(out, Detection{
			Start: loc[0], End: loc[1],
			Lookups: []lookup{{Real: spacedAadhaar(digits), Type: tokenstore.EntityAadhaar}},
			Format:  func(tokens []string) string { return fillDigits(val, stripNonDigits(tokens[0])) },
		})
	}
	return out, nil
}

// isDegenerateDigitRun reports whether digits is all one repeated digit,
// or a simple ascending/descending run: placeholder-shaped values
// ("000000000000", "123456789012") that could coincidentally pass the
// Verhoeff check but are never real.
func isDegenerateDigitRun(digits string) bool {
	if digits == "" {
		return false
	}
	allSame := true
	ascending := true
	descending := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
		}
		if digits[i] != digits[i-1]+1 {
			ascending = false
		}
		if digits[i] != digits[i-1]-1 {
			descending = false
		}
	}
	return allSame || ascending || descending
}

// --- PAN (Indian Permanent Account Number) -------------------------------
//
// Structure (confirmed against the Income Tax Department's own published
// description, not assumed): positions 1-3 are an arbitrary AAA-ZZZ
// letter sequence with no individual significance; position 4 is a
// holder-type code from a small fixed set (checked below); position 5 is
// the first letter of the holder's name/surname (no constraint, so it can't be
// used for validation); positions 6-9 are 4 digits; position 10 is
// documented as "a check-sum to verify validity" but, unlike Aadhaar's
// publicly specified Verhoeff algorithm, the Income Tax Department has
// never published the actual checksum formula, so it can't be
// implemented or verified here. The holder-type-code gate below is
// therefore the strongest structural check available without guessing at
// an unverified algorithm, which risks false negatives (rejecting real
// PANs) worse than the false-positive reduction it would buy.

var panRe = regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`)

// panValidHolderCodes are the real, documented 4th-character values (the
// "holder type") a genuine PAN can have: P (individual), C (company), H
// (HUF), A (AOP), B (BOI), G (government), J (artificial juridical
// person), L (local authority), F (firm), T (trust). Restricting to this
// set (instead of accepting any letter) rejects most of the random
// 10-char uppercase-alnum strings shape alone would otherwise match.
var panValidHolderCodes = map[byte]bool{
	'P': true, 'C': true, 'H': true, 'A': true, 'B': true,
	'G': true, 'J': true, 'L': true, 'F': true, 'T': true,
}

type panDetector struct{}

func (panDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, loc := range panRe.FindAllStringIndex(text, -1) {
		val := text[loc[0]:loc[1]]
		if strings.HasPrefix(val, tokenstore.TokenPANPrefix) {
			continue // already a token
		}
		if !panValidHolderCodes[val[3]] {
			continue // 4th character isn't a real holder-type code
		}
		out = append(out, simpleDetection(loc[0], loc[1], val, tokenstore.EntityPAN))
	}
	return out, nil
}

// --- vendor credential detectors -------------------------------------------
//
// All ten below are fully opaque, whole-secret detections (see
// EntityGitHubToken's doc comment in store.go for why no structure is
// preserved), narrowed to the subset genuinely likely to show up in
// pentest recon (leaked configs, .env files, CI logs, source code)
// rather than the full space of consumer-SaaS API key formats, which is
// out of scope for this tool. None of these detectors validate via
// checksum math or a live API call (GitHub user lookup, Slack auth.test,
// etc.), deliberately: a silent redaction proxy making outbound calls
// to test whether a found credential is real would itself be a
// detectable, unwanted side effect (see intlphone.go's sibling reasoning
// on this same tradeoff).

var githubTokenRe = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b`)

var githubTokenDetector = wholeMatchDetector{githubTokenRe, tokenstore.EntityGitHubToken, tokenstore.TokenGitHubPrefix}

// gitlabTokenRe matches a GitLab token of any type: a personal, project or
// group access token (glpat-), a deploy token (gldt-), a runner's (glrt-), a
// trigger token (glptt-) and the others of GitLab's token overview. A newer one
// is longer and ends in its version and checksum, behind a dot.
var gitlabTokenRe = regexp.MustCompile(`\bgl(?:pat|dt|rtr?|cbt|jsrt|ptt|ft|imt|agent|oas|wt|soat|ffct|hcat)-(?:[a-zA-Z0-9\-=_]{20,300}\.(?:[0-9a-z]{2}\.)?[0-9a-z]{9}\b|` + keyEnd(`[a-zA-Z0-9\-=_]`, 20, 300) + `)`)

var gitlabTokenDetector = gitlabDetector{wholeMatchDetector{gitlabTokenRe, tokenstore.EntityGitLabToken, tokenstore.TokenGitLabPrefix}}

type gitlabDetector struct{ wholeMatchDetector }

// Detect leaves out names in small letters ("glrt-the-build-runner"), which
// a random token never is, but for glpat-.
func (d gitlabDetector) Detect(text string) ([]Detection, error) {
	dets, err := d.wholeMatchDetector.Detect(text)
	return slices.DeleteFunc(dets, func(d Detection) bool {
		val := text[d.Start:d.End]
		return !strings.HasPrefix(val, "glpat-") && !strings.ContainsAny(val, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	}), err
}

// slackTokenRe covers all four Slack token sub-types (xoxb/xoxp/xoxa/
// xoxr: bot/user/workspace-access/workspace-refresh) in one pattern,
// since RE2 character classes make that a safe merge (the shapes are
// otherwise identical); the placeholder keeps the sub-type's prefix (see
// tokenstore.KeyType).
var slackTokenRe = regexp.MustCompile(`\bxox[bpar]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*\b`)

var slackTokenDetector = wholeMatchDetector{slackTokenRe, tokenstore.EntitySlackToken, tokenstore.TokenSlackTokenPrefix}

// slackWebhookRe matches both the "services" and "workflows" webhook URL
// shapes, capturing (group 1) the sensitive workspace/secret path
// separately from (implicit, outside the match) nothing. Unlike Bearer,
// the whole match including "hooks.slack.com/..." is redacted here,
// because unlike "Bearer " that host IS worth hiding: it confirms the
// target uses Slack at all, which combined with the rest of a report is
// more identifying than the generic word "Bearer" ever was.
//
// The scheme is optional, not required: a webhook noted or pasted
// without its "https://" (a config value storing host+path only,
// markdown that stripped the protocol) still has the same sensitive
// path after "hooks.slack.com/services/...", and requiring the scheme
// would leave that path to the generic domain detector instead, which
// only protects "hooks.slack.com" itself and leaves the actual secret
// (the team/bot/token path) unredacted right next to it.
var slackWebhookRe = regexp.MustCompile(`\b(?:https?://)?hooks\.slack\.com/(?:services|workflows)/\S+`)

var slackWebhookDetector = wholeMatchDetector{slackWebhookRe, tokenstore.EntitySlackWebhook, tokenstore.TokenSlackWebhookMarker}

// stripeKeyRe matches secret (sk_) and restricted (rk_) Stripe keys, live
// or test mode; publishable keys (pk_live_/pk_test_) are meant to be
// public and aren't secrets, so they're out of scope for this detector.
// Test-mode secret/restricted keys (sk_test_/rk_test_) are
// included too: same character shape and zero additional false-positive
// risk as the live-mode pattern, and test keys turn up in leaked
// .env/config dumps at least as often as live ones since they're
// handled less carefully: a real Stripe account credential either way,
// just scoped to Stripe's test environment instead of production.
// whsec_ is the secret a webhook is signed with, at Stripe and others; the
// part behind it can be base64, with "+", "/" and "=".
var stripeKeyRe = regexp.MustCompile(`\b(?:[rs]k_(?:live|test)_[a-zA-Z0-9]{20,247}\b|whsec_(?:[a-zA-Z0-9+/]{32,100}={1,2}|[a-zA-Z0-9+/]{31,99}(?:[+/]|[a-zA-Z0-9]\b)))`)

var stripeKeyDetector = wholeMatchDetector{stripeKeyRe, tokenstore.EntityStripeKey, tokenstore.TokenStripePrefix}

// googleAPIKeyRe matches the "AIzaSy"-prefixed key shape, used broadly
// across Google Cloud API keys (not just Gemini/Generative Language API
// keys, which is where this prefix is most commonly seen leaked).
var googleAPIKeyRe = regexp.MustCompile(`\bAIzaSy` + keyEnd(`[A-Za-z0-9_-]`, 33, 33))

var googleAPIKeyDetector = wholeMatchDetector{googleAPIKeyRe, tokenstore.EntityGoogleAPIKey, tokenstore.TokenGoogleAPIKeyPrefix}

var npmTokenRe = regexp.MustCompile(`\bnpm_[0-9a-zA-Z]{36}\b`)

var npmTokenDetector = wholeMatchDetector{npmTokenRe, tokenstore.EntityNPMToken, tokenstore.TokenNPMPrefix}

// twilioSIDRe matches only the Account SID ("AC" + 32 hex), not a paired
// auth-token pattern: a generic 32-hex-char "auth token" is
// indistinguishable from any other 32-hex string (an MD5 hash, a git
// blob-ish string, any random hex blob constantly present in pentest
// output) and would be a real false-positive-flood risk. The SID alone,
// with its "AC" prefix and fixed length, is distinctive enough to keep.
// So is "SK", an API key's.
var twilioSIDRe = regexp.MustCompile(`\b(?:AC|SK)[0-9a-f]{32}\b`)

var twilioSIDDetector = wholeMatchDetector{twilioSIDRe, tokenstore.EntityTwilioSID, tokenstore.TokenTwilioSIDPrefix}

var sendGridKeyRe = regexp.MustCompile(`\bSG\.[\w-]{20,24}\.` + keyEnd(`[\w-]`, 39, 50))

var sendGridKeyDetector = wholeMatchDetector{sendGridKeyRe, tokenstore.EntitySendGridKey, tokenstore.TokenSendGridPrefix}

// --- connection strings with embedded credentials --------------------------
//
// ADO.NET/ODBC-style: semicolon-separated "Key=Value;..." pairs, e.g.
// "Server=10.0.0.5;Database=erp;User Id=sa;Password=...;", common in
// .NET/Windows environments. A value here is a password whatever it looks
// like, a plain word included, because of the server or user key near it;
// passwordDetector is stricter. (A login in a link is in link_login.go.)
var adoPasswordRe = regexp.MustCompile(`(?i)\b(?:password|pwd)\s*=\s*([^;'"\s]{1,128})`)

var adoContextRe = regexp.MustCompile(`(?i)(?:server|data source|uid|user id)\s*=`)

// folderRe is a path as PWD holds it.
var folderRe = regexp.MustCompile(`^(?:~|[A-Za-z]:)?[/\\][^;]*$|^~$`)

// adoContextWindow is how far around a "password=" match this looks for
// a server/host-identifying key before treating it as a genuine
// connection-string credential rather than an unrelated "password=" in
// prose.
const adoContextWindow = 150

type connStringDetector struct{}

func (connStringDetector) Detect(text string) ([]Detection, error) {
	out := linkLoginDetections(text)

	for _, m := range adoPasswordRe.FindAllStringSubmatchIndex(text, -1) {
		valStart, valEnd := m[2], valueEnd(text, m[2], m[3])
		val := text[valStart:valEnd]
		if strings.Contains(val, tokenstore.TokenConnStringMarker) || strings.HasPrefix(val, tokenstore.TokenPasswordPrefix) {
			continue // already a token
		}
		if strings.HasPrefix(text[m[0]:m[1]], "PWD") && folderRe.MatchString(val) {
			continue // the shell's current folder; id prints "uid=" near it
		}
		winStart := max(valStart-adoContextWindow, 0)
		winEnd := min(valEnd+adoContextWindow, len(text))
		if !adoContextRe.MatchString(text[winStart:winEnd]) {
			continue // no nearby Server=/Data Source=/Uid=, so not a connection string
		}
		out = append(out, simpleDetection(valStart, valEnd, val, tokenstore.EntityPassword))
	}

	return out, nil
}

// --- second batch: cloud/CI/secrets-manager/AI-provider credentials -------
//
// Azure DevOps PAT and Travis CI tokens are deliberately left out: both
// are just a loose keyword near a generic 20-50 character alnum blob
// with no distinctive fixed prefix baked into the credential's own
// shape, a meaningfully higher false-positive risk than everything else
// in this file, which all anchor on a fixed, credential-specific prefix
// or marker substring that's vanishingly unlikely to appear by
// coincidence.

var digitalOceanRe = regexp.MustCompile(`\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b`)

var digitalOceanDetector = wholeMatchDetector{digitalOceanRe, tokenstore.EntityDigitalOcean, tokenstore.TokenDigitalOceanPrefix}

// cloudflareRe combines the API-token (cfat_/cfut_) and global-API-key
// (cfk_) shapes, both "cf" + a fixed suffix length.
var cloudflareRe = regexp.MustCompile(`\bcf(?:[ua]t|k)_[a-zA-Z0-9]{40}[a-f0-9]{8}\b`)

var cloudflareDetector = wholeMatchDetector{cloudflareRe, tokenstore.EntityCloudflare, tokenstore.TokenCloudflarePrefix}

// azureStorageKeyRe looks for an "AccountKey="/"AccessKey="/"StorageKey="
// keyword immediately (within 25 chars) followed by the base64-shaped
// key value itself (86-88 chars, optionally "="-padded); the value
// shape alone is distinctive enough (a coincidental 86+ char base64 run
// is vanishingly unlikely) that the short keyword window is just extra
// confidence, not the sole signal, unlike a bare "password=" keyword.
var azureStorageKeyRe = regexp.MustCompile(`(?i)(?:account|access|storage)[_.-]?key(?:.|\s){0,25}?([A-Za-z0-9+/-]{86,88}={0,2})`)

var azureStorageKeyDetector = capturedMatchDetector{azureStorageKeyRe, tokenstore.EntityAzureStorageKey, tokenstore.TokenAzureStorageKeyPrefix}

// artifactoryRe combines the API-key (AKCp...) and reference-token
// (cmVmdGtu..., base64 of the literal string "reftkn") shapes.
var artifactoryRe = regexp.MustCompile(`\b(?:AKCp[a-zA-Z0-9]{69}|cmVmdGtu[A-Za-z0-9]{56})\b`)

var artifactoryDetector = wholeMatchDetector{artifactoryRe, tokenstore.EntityArtifactory, tokenstore.TokenArtifactoryPrefix}

var dockerHubRe = regexp.MustCompile(`\b(?:dckr_pat_` + keyEnd(`[a-zA-Z0-9_-]`, 27, 27) + `|dckr_oat_` + keyEnd(`[a-zA-Z0-9_-]`, 32, 32) + `)`)

var dockerHubDetector = wholeMatchDetector{dockerHubRe, tokenstore.EntityDockerHub, tokenstore.TokenDockerHubPrefix}

var circleCIRe = regexp.MustCompile(`\bCCIP(?:AT|RJ)_[a-zA-Z0-9]{22}_[a-fA-F0-9]{40}\b`)

var circleCIDetector = wholeMatchDetector{circleCIRe, tokenstore.EntityCircleCI, tokenstore.TokenCircleCIPrefix}

// terraformRe requires the literal ".atlasv1." infix, a highly
// distinctive fixed anchor baked into the token's own shape.
var terraformRe = regexp.MustCompile(`\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9]{67}\b`)

var terraformDetector = wholeMatchDetector{terraformRe, tokenstore.EntityTerraform, tokenstore.TokenTerraformPrefix}

// snykRe uses a keyword-then-any-chars-then-pattern sequence, an
// ordinary forward-only match that needs no lookaround at all despite
// RE2 not supporting it. Detection span is the capture group (the UUID
// alone), leaving the "snyk" keyword and whatever sits between it and
// the token as untouched literal context.
var snykRe = regexp.MustCompile(`(?i:snyk)(?:.|[\n\r]){0,40}?\b([0-9a-z]{8}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{12})\b`)

var snykDetector = capturedMatchDetector{snykRe, tokenstore.EntitySnyk, tokenstore.TokenSnykPrefix}

var bitbucketRe = regexp.MustCompile(`\bATBB[A-Za-z0-9_=.-]{20,}\b`)

var bitbucketDetector = wholeMatchDetector{bitbucketRe, tokenstore.EntityBitbucket, tokenstore.TokenBitbucketPrefix}

// vaultRe covers the two current, fixed-prefix HashiCorp Vault token
// shapes (hvs. service tokens, hvb. batch tokens). Deliberately excludes
// the legacy "s." + 18-40 char form: "s." is far too short and common a
// substring to safely anchor on.
var vaultRe = regexp.MustCompile(`\bhv[sb]\.` + keyEnd(`[A-Za-z0-9_.-]`, 50, 300))

var vaultDetector = wholeMatchDetector{vaultRe, tokenstore.EntityVault, tokenstore.TokenVaultPrefix}

// openAIRe requires the literal "T3BlbkFJ" infix (base64 of a fixed
// byte sequence OpenAI always embeds), the distinctive anchor, not the
// surrounding alnum runs.
var openAIRe = regexp.MustCompile(`\bsk-(?:(?:proj|svcacct|service)-[A-Za-z0-9_-]+|[a-zA-Z0-9]+)T3BlbkFJ` + keyEnd(`[A-Za-z0-9_-]`, 1, 0))

var openAIDetector = wholeMatchDetector{openAIRe, tokenstore.EntityOpenAI, tokenstore.TokenOpenAIPrefix}

// anthropicKeyRe is worth having given this proxy's own domain: it
// forwards every request to the Anthropic API, so a real Anthropic key
// leaking through it (e.g. a client's own key pasted into a debugging
// session) would be a direct, self-referential failure.
var anthropicKeyRe = regexp.MustCompile(`\bsk-ant-(?:admin01|api03)-[\w-]{93}AA\b`)

var anthropicKeyDetector = wholeMatchDetector{anthropicKeyRe, tokenstore.EntityAnthropicKey, tokenstore.TokenAnthropicPrefix}

// razorpayRe matches only the key ID (rzp_live_..., rzp_test_...), not a paired
// "secret" pattern: a generic 24-char alnum secret (like Twilio's
// generic auth-token half) is indistinguishable from any other 24-char
// alnum string and would be a false-positive-flood risk on its own, so
// it's deliberately left out here.
var razorpayRe = regexp.MustCompile(`(?i)\brzp_(?:live|test)_[A-Za-z0-9]{14}\b`)

var razorpayDetector = wholeMatchDetector{razorpayRe, tokenstore.EntityRazorpay, tokenstore.TokenRazorpayPrefix}

// --- Other vendor-prefixed keys -------------------------------------------

// vendorKeyPatterns are credential shapes with a vendor-specific prefix
// that have no dedicated detector. Each is distinctive enough to match
// without a keyword next to it, which is where the generic
// bareCredentialKeywordRe cannot help: a key pasted into a log line or a
// sentence. Where a pattern has a capture group, only the group is the
// secret.
//
// They share one opaque token shape (tokenstore.EntityBearerToken) with the
// vendor's name in it, instead of a look-alike each, which keeps a new entry
// here to a single line.
var vendorKeyPatterns = []struct {
	kind string // see tokenstore.SecretKinds
	re   *regexp.Regexp
}{
	// Google OAuth client secret and access token.
	{"google-oauth", regexp.MustCompile(`\bGOCSPX-` + keyEnd(`[A-Za-z0-9_-]`, 28, 28))},
	{"google-oauth", regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{30,}`)},
	// Hugging Face user access token.
	{"huggingface", regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,40}\b`)},
	// Shopify access tokens (private app, custom app, shared secret, partner).
	{"shopify", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`)},
	// PyPI upload token: the fixed prefix is base64 of "pypi.org".
	{"pypi", regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`)},
	// Databricks personal access token.
	{"databricks", regexp.MustCompile(`\bdapi[0-9a-f]{32}\b`)},
	// Slack app-level token (xox?- tokens have their own detector).
	{"slack-app", regexp.MustCompile(`\bxapp-\d-[A-Z0-9]{8,}-\d{10,}-[A-Za-z0-9]{32,}\b`)},
	// Telegram bot token: numeric bot id, then a 35-character secret.
	{"telegram", regexp.MustCompile(`\b\d{8,10}:AA` + keyEnd(`[A-Za-z0-9_-]`, 33, 33))},
	// Discord bot token: base64 user id, timestamp, HMAC.
	{"discord", regexp.MustCompile(`\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.` + keyEnd(`[A-Za-z0-9_-]`, 27, 38))},
	// Microsoft Entra (Azure AD) client secret.
	{"entra", regexp.MustCompile(`(?:^|[^A-Za-z0-9_~.-])([A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34})(?:$|[^A-Za-z0-9_~.-])`)},
	// Azure Storage shared access signature: the sig parameter is the
	// credential; the rest of the URL is redacted as a URL already.
	{"azure-sas", regexp.MustCompile(`[?&]sig=([A-Za-z0-9%+/]{40,}(?:=|%3[Dd]){0,2})`)},
}

type vendorKeyDetector struct{}

// ownKeyDetectors have a type each for the key of one vendor.
var ownKeyDetectors = []wholeMatchDetector{githubTokenDetector, gitlabTokenDetector.wholeMatchDetector, slackTokenDetector, stripeKeyDetector, googleAPIKeyDetector,
	npmTokenDetector, twilioSIDDetector, sendGridKeyDetector, digitalOceanDetector, cloudflareDetector, artifactoryDetector, dockerHubDetector,
	circleCIDetector, terraformDetector, vaultDetector, openAIDetector, anthropicKeyDetector, razorpayDetector}

// tokenKind is EntityBearerToken with what real shows to be the key of one
// vendor: "Bearer ghp_..." is found by its label, as any token.
func tokenKind(real string) tokenstore.EntityType {
	isWhole := func(loc []int) bool {
		return loc != nil && (loc[0] == 0 && loc[1] == len(real) || len(loc) == 4 && loc[2] == 0 && loc[3] == len(real))
	}
	for _, d := range ownKeyDetectors {
		if isWhole(d.re.FindStringIndex(real)) {
			return tokenstore.ShownAs(tokenstore.EntityBearerToken, tokenstore.KeyType(d.entity, real))
		}
	}
	for _, vendor := range vendorKeyPatterns {
		if isWhole(vendor.re.FindStringSubmatchIndex(real)) {
			return tokenstore.LabelledType(tokenstore.EntityBearerToken, vendor.kind)
		}
	}
	return tokenstore.EntityBearerToken
}

func (vendorKeyDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, vendor := range vendorKeyPatterns {
		for _, loc := range vendor.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[0], loc[1]
			if len(loc) >= 4 && loc[2] >= 0 {
				start, end = loc[2], loc[3]
			}
			val := text[start:end]
			if len(loc) == 2 {
				val = withoutLine(vendor.re, val)
				end = start + len(val)
			}
			if val == "" || strings.Contains(val, tokenstore.TokenBearerPrefix) {
				continue // no key, or already a token
			}
			d := simpleDetection(start, end, val, tokenstore.EntityBearerToken)
			d.Lookups[0].label = vendor.kind
			out = append(out, d)
		}
	}
	return out, nil
}

// --- Single-label internal hostnames --------------------------------------

// A hostname with no dot ("appdbnode02", "internalhost07") is invisible
// to the domain detector, which needs a public suffix, yet on an
// internal network that is what most hosts are called. On its own such a
// word is indistinguishable from any identifier, so it is recognised
// only by position: as the host of a URL, or after "@" with a port.
//
// The scheme must be letters only, which keeps out the "h1://..." that a
// go.sum hash can begin with, and a mixed-case label is skipped as an
// encoded blob. Two further limits keep ordinary development text out: the label must
// be at least five characters and contain a digit. That is how server
// names are overwhelmingly written, and it excludes "localhost" and the
// service names of a compose file ("db", "redis", "api", "web"). A host
// named without a digit, and any mention outside these positions, still
// needs `rules block`.
var (
	bareHostInURLRe      = regexp.MustCompile(`(?i)\b[a-z][a-z+.-]+://(?:[^\s/@]+@)?([a-z][a-z0-9-]{3,61}[a-z0-9])(?::\d{1,5})?(?:[^a-z0-9.:@-]|$)`)
	bareHostAtPortRe     = regexp.MustCompile(`(?i)@([a-z][a-z0-9-]{3,61}[a-z0-9]):\d{1,5}\b`)
	genericHostExampleRe = regexp.MustCompile(`^(?:host|hostname|myhost|server|example|node|machine)\d+$`)
	domainTokenOnlyRe    = regexp.MustCompile(`^` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}$`)
)

type bareHostDetector struct{}

func (bareHostDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	for _, re := range []*regexp.Regexp{bareHostInURLRe, bareHostAtPortRe} {
		for _, loc := range re.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[2], loc[3]
			orig := text[start:end]
			label := strings.ToLower(orig)
			if !strings.ContainsAny(label, "0123456789") || domainTokenOnlyRe.MatchString(label) ||
				strings.HasPrefix(label, strings.ToLower(tokenstore.TokenConnStringMarker)) {
				continue // no digit, or already one of this tool's own tokens
			}
			if orig != label && orig != strings.ToUpper(orig) {
				continue // mixed case: an encoded blob or an identifier, not how hosts are written
			}
			if genericHostExampleRe.MatchString(label) {
				continue // "host1", "server2": documentation stand-ins
			}
			// Stored as a domain so it gets a domain-shaped token, which
			// is still a valid hostname where it stands; having no public
			// suffix, it has no suffix to echo.
			out = append(out, simpleDetection(start, end, label, tokenstore.EntityDomain))
		}
	}
	return out, nil
}
