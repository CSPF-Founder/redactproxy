package redact

import (
	"bytes"
	"cmp"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Engine performs bidirectional substitution over text using a set of
// pluggable Detectors (for the tokenize/real->token direction) and a
// fixed set of token-namespace patterns (for the detokenize/token->real
// direction, which needs no pluggability, since the token formats are this
// tool's own implementation detail, not user-configurable PII shapes).
//
// The active detector set and allow-list are held behind atomic.Pointer,
// not a plain field, so SetDetectors/SetAllowPatterns can be called
// concurrently with in-flight Tokenize calls: a live rule reload (no
// process restart) swaps them for calls that start afterward, without
// touching a call already in progress or requiring a lock on the hot
// path.
type Engine struct {
	store         *tokenstore.Store
	known         knownValues
	detectors     atomic.Pointer[[]Detector]
	allowPatterns atomic.Pointer[allowSet]
	debug         atomic.Pointer[debuglog.Logger]
	cache         *tokenizeCache
	// gen tags which SetDetectors/SetAllowPatterns generation the active
	// config is on; see tokenize_cache.go's doc comment for why the
	// cache compares this per-lookup instead of relying on clear() alone
	// to invalidate stale entries around a live reload. Bumped by
	// SetDetectors/SetAllowPatterns; read once per Tokenize call.
	gen atomic.Uint64

	logger          atomic.Pointer[slog.Logger] // nil: say nothing
	base64CutLogged atomic.Bool
}

// New builds an Engine over store using the given detectors. Pass
// DefaultDetectors() for the standard regex set.
//
// Allow-patterns default to BuiltinAllowPatterns(nil), the curated
// well-known-platform/security-testing-service exclusions active with
// nothing disabled, rather than empty, so a bare New(store,
// DefaultDetectors()...) keeps the same default protective behavior
// DefaultDetectors() implies without a caller also having to know to
// wire in BuiltinAllowPatterns separately. cmd/redactproxy's
// effectiveAllowPatterns still calls SetAllowPatterns explicitly once
// rules.json is loaded, since only then is the real Disabled set known,
// so this default is what's active in between (and for anything
// constructing an Engine directly, e.g. tests, without going through
// that wiring at all).
func New(store *tokenstore.Store, detectors ...Detector) *Engine {
	e := &Engine{store: store, cache: newTokenizeCache()}
	e.detectors.Store(&detectors)
	e.allowPatterns.Store(newAllowSet(BuiltinAllowPatterns(nil)))
	return e
}

// allowSet is the allow-list as one value, so a reload swaps the
// patterns and the literal hosts derived from them together.
type allowSet struct {
	patterns []*regexp.Regexp
	// hosts holds, lowercased, the value of every allow pattern that is
	// a plain literal, "(?i)^value$" as rules.json literal entries
	// compile. Only these are compared with a detection's whole host;
	// a regex entry is matched against lookup values alone, so "^dev"
	// cannot exempt dev.<client domain>.
	hosts map[string]bool
	// names holds the first label of each of those that is a whole domain.
	names map[string]bool
	// builtin holds the patterns of the built-in lists. Those are about
	// hosts, and never let a password or a key through: "Winter2025x" in
	// "password=Winter2025x.github.com" is no less a password for its end.
	builtin map[*regexp.Regexp]bool
	// domains are those of the built-in patterns, and own the other
	// patterns: looking a name up is far quicker than trying hundreds of
	// patterns on it.
	domains map[string]bool
	own     []*regexp.Regexp
	// nets holds the literal entries that are an address or a network,
	// forms those of a number as the store has it (see StoredForms): both
	// are matched however the text writes them.
	nets  []netip.Prefix
	forms map[string]bool
}

// matches reports whether an entry is for v, a value of type t.
func (s *allowSet) matches(v string, t tokenstore.EntityType) bool {
	if isHostType(t) && len(s.domains) > 0 {
		for name := strings.ToLower(v); ; {
			if s.domains[name] {
				return true
			}
			_, rest, ok := strings.Cut(name, ".")
			if !ok {
				break
			}
			name = rest
		}
	}
	return slices.ContainsFunc(s.own, func(re *regexp.Regexp) bool { return re.MatchString(v) })
}

// covers reports whether an entry is for the address or number that d,
// written as text, stands for.
func (s *allowSet) covers(d Detection, written string) bool {
	switch d.Lookups[0].Type.Base() {
	case tokenstore.EntityIPNetwork, tokenstore.EntityIPv6Network:
		if d.written != "" {
			written = d.written
		}
		addr, err := netip.ParseAddr(written)
		if err != nil {
			addr, err = netip.ParseAddr(strings.NewReplacer("-", ".", "_", ".").Replace(written))
		}
		if err != nil {
			return false
		}
		for _, n := range s.nets {
			if n.Contains(addr) {
				return true
			}
		}
		written = addr.String()
	case tokenstore.EntityPhone, tokenstore.EntityIntlPhone, tokenstore.EntityAadhaar, tokenstore.EntityCard, tokenstore.EntityIBAN, tokenstore.EntitySSN, tokenstore.EntityMAC:
		if s.forms[d.Lookups[0].Real] {
			return true
		}
	case tokenstore.EntityEmailLocal: // see personalPaths
		return d.written != "" && s.matches(d.written, tokenstore.EntityDomain)
	default:
		return false
	}
	return slices.ContainsFunc(s.own, func(re *regexp.Regexp) bool { return re.MatchString(written) })
}

// isNameType reports whether t is a name that is looked for by itself.
func isNameType(t tokenstore.EntityType) bool {
	switch t {
	case tokenstore.EntityTenant, tokenstore.EntityWinDomain, tokenstore.EntityWinDomainForm, tokenstore.EntityWinUser, tokenstore.EntityWinUserForm:
		return true
	}
	return false
}

// isHostType reports whether t is, or is written with, a host or address.
func isHostType(t tokenstore.EntityType) bool {
	switch t {
	case tokenstore.EntityDomain, tokenstore.EntityEmailLocal, tokenstore.EntityIPNetwork, tokenstore.EntityIPv6Network, tokenstore.EntityCustomBlock:
		return true
	}
	return false
}

func newAllowSet(patterns []*regexp.Regexp) *allowSet {
	set := &allowSet{patterns: append([]*regexp.Regexp(nil), patterns...), builtin: map[*regexp.Regexp]bool{}}
	for _, list := range builtinAllowlists {
		for _, re := range list.patterns {
			set.builtin[re] = true
		}
	}
	set.domains = map[string]bool{}
	for _, re := range patterns {
		if d, ok := builtinPatternDomain(re.String()); ok && set.builtin[re] {
			set.domains[d] = true
		} else {
			set.own = append(set.own, re)
		}
	}
	for _, re := range patterns {
		if v, ok := literalAllowValue(re.String()); ok {
			if set.hosts == nil {
				set.hosts = map[string]bool{}
			}
			set.hosts[strings.ToLower(v)] = true
			if parts, ok := splitDomain(strings.ToLower(v)); ok && parts.subdomainPrefix == "" && !set.builtin[re] {
				if set.names == nil {
					set.names = map[string]bool{}
				}
				set.names[parts.orgLabel] = true
			}
			if n, err := netip.ParsePrefix(v); err == nil {
				set.nets = append(set.nets, n.Masked())
			} else if a, err := netip.ParseAddr(v); err == nil {
				set.nets = append(set.nets, netip.PrefixFrom(a, a.BitLen()))
			}
			for _, form := range StoredForms(v) {
				if set.forms == nil {
					set.forms = map[string]bool{}
				}
				set.forms[form] = true
			}
		}
	}
	return set
}

// literalAllowValue returns the literal value of a pattern written as
// "(?i)^" + regexp.QuoteMeta(value) + "$", and false for anything else.
func literalAllowValue(src string) (string, bool) {
	inner, ok := strings.CutPrefix(src, "(?i)^")
	if !ok {
		return "", false
	}
	inner, ok = strings.CutSuffix(inner, "$")
	if !ok || inner == "" {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
		}
		b.WriteByte(inner[i])
	}
	v := b.String()
	if regexp.QuoteMeta(v) != inner {
		return "", false
	}
	return v, true
}

// SetDebugLogger sets (or replaces) the optional debug sink; see
// package debuglog. A nil logger (the default) disables debug logging
// entirely, at effectively zero cost per call (Enabled short-circuits on
// a nil *Logger).
func (e *Engine) SetDebugLogger(l *debuglog.Logger) {
	e.debug.Store(l)
}

// SetDetectors atomically replaces the active detector set. Safe to call
// while Tokenize calls are in flight: each call reads the detector set
// once at the start, so this only affects calls that start afterward.
//
// Also bumps the cache generation and clears the tokenize cache (see
// tokenize_cache.go): a cached (text -> output) entry was computed under
// the PREVIOUS detector set, and text that hasn't changed a single byte
// can still need a different result once a category is enabled/disabled.
// Serving a stale cached answer here would silently ignore a live
// rule-reload for any text already seen before the change, exactly the
// kind of under-redaction risk this tool exists to prevent. The
// generation bump is what actually guarantees this (see
// tokenizeCache.get's doc comment for why clear() alone has a race);
// clear() is kept alongside it purely to free the now-permanently-stale
// entries' memory promptly rather than waiting for LRU eviction to get
// around to them.
func (e *Engine) SetDetectors(detectors []Detector) {
	cp := append([]Detector(nil), detectors...)
	e.detectors.Store(&cp)
	e.gen.Add(1)
	e.cache.clear()
}

// SetAllowPatterns atomically replaces the allow-list: any Detection
// with at least one Lookup whose Real value matches one of these
// patterns is dropped entirely before substitution (see Tokenize's
// filterAllowed step), left as literal text even though a detector
// matched it. Whole-detection, not per-lookup: allow-listing a domain
// also leaves an email at that domain untouched, local part included,
// rather than trying to partially redact a Detection whose Format
// function expects every one of its Lookups to have resolved to a real
// token.
//
// Also bumps the cache generation and clears the tokenize cache, for the
// identical reason SetDetectors does; see its doc comment.
func (e *Engine) SetAllowPatterns(patterns []*regexp.Regexp) {
	e.allowPatterns.Store(newAllowSet(patterns))
	e.gen.Add(1)
	e.cache.clear()
}

// Tokenize replaces every detected real value in text with its token,
// minting new tokens for values seen for the first time. It fails closed:
// if any detector errors, or if the token store fails to mint/persist a
// token for any detected value, Tokenize returns an error and the
// (possibly partially built) string is discarded, and callers must never
// forward text after a Tokenize error, since that could mean real PII
// reaching the model un-redacted.
//
// Checks the tokenize cache first (see tokenize_cache.go): Claude Code
// resends the full conversation history on every API call, so the same
// message/tool-result text (the system prompt and CLAUDE.md note above
// all, which repeat on literally every single request) gets rescanned
// by every detector on every turn without this. A cache hit skips
// collectDetections/filterAllowed/resolveOverlaps and the mint loop
// below entirely, including their debug-log calls: re-logging the exact
// same NewValue/Replacement events every time identical text is resent
// would be noise, not signal, so a cache hit is deliberately silent;
// the first call already logged the real detail.
func (e *Engine) Tokenize(text string) (string, error) {
	out, _, err := e.tokenizeKept(text)
	return out, err
}

// tokenizeKept is Tokenize that also returns the result's kept values
// (see anyKnownNow), for a caller that caches text containing this
// text's result: tokenizeEscapedDots.
func (e *Engine) tokenizeKept(text string) (string, []string, error) {
	// Read once, use for both the lookup below and the store at the end;
	// see Engine.gen's doc comment. Capturing it up front (rather than
	// re-reading at put time) means a concurrent SetDetectors/
	// SetAllowPatterns mid-call can only ever make this call's own
	// result look stale to LATER lookups (a wasted cache slot, safe),
	// never cause it to be miscategorized as valid for a generation it
	// wasn't actually computed under (unsafe).
	//
	// The store's delete count is folded in for the same reason: after
	// `tokens remove` (the running proxy's console does this live) a
	// cached output can hold a token whose mapping is gone. Both counters
	// only grow, so their sum identifies a configuration-and-store state
	// no earlier entry can share.
	//
	// The label-only version (see knownValueDetections) is kept apart:
	// it moves every time a new password or other label-only secret is
	// minted, and treating that as a miss rescanned the whole history on
	// the next request, seconds per request in a long session. Text
	// cached before a secret became known is scanned again only if it
	// contains that secret; otherwise the cached output is still exact.
	gen := e.gen.Load() + e.store.DeleteCount()
	labelVer := e.store.LabelOnlyVersion()
	if cached, ver, kept, ok := e.cache.get(text, gen); ok && !e.anyKnownNow(kept) {
		if ver == labelVer {
			return cached, kept, nil
		}
		if !e.knownAddedSinceIn(text, ver) && !e.knownAddedInBase64(text, ver) {
			e.cache.put(text, cached, kept, gen, labelVer)
			return cached, kept, nil
		}
	}

	// A detector's regex slices a byte span straight out of text without
	// checking it's valid UTF-8, so an invalid byte sequence caught up in
	// a match would be stored verbatim as a token's real value and later
	// corrupt whatever otherwise-valid-UTF-8 output it gets substituted
	// back into on Detokenize. jsonwalk.Tokenize already blocks this at
	// the JSON-body level (gjson's own validity check doesn't reject
	// invalid UTF-8 inside a string value, so that guard is separate);
	// this repeats the check here so any other caller of this lower-level
	// API gets the same protection. Checked only after the cache lookup
	// above (not before it): utf8.ValidString is O(len(text)), and a
	// cache hit means this exact text already passed this same check the
	// first time it was seen and cached, so paying for it again on every
	// repeat of the same text (Claude Code resends full conversation
	// history on every turn) would be pure waste.
	if !utf8.ValidString(text) {
		return "", nil, fmt.Errorf("text contains invalid UTF-8")
	}

	key := text // the cache key: the text as given, before the backstop rewrites it
	text, err := e.domainBackstopPass(text)
	if err != nil {
		return "", nil, err
	}

	found, err := e.scan(text)
	if err != nil {
		return "", nil, err
	}
	result, kept, open, err := e.mainPass(text, found)
	if err != nil {
		return "", nil, err
	}
	// The pass looks for known label-only values (passwords and the like)
	// before it mints anything, so one learnt from its label in this very
	// text was missed where the text repeats it without the label, or
	// matched there as an older, shorter known value. When the call added
	// such a value, run the pass again: everything it minted is in the
	// store now, so this gives exactly what a later call would. Such a call
	// writes its replacements to the debug log twice; it is rare, and only
	// the first pass logs the new values.
	if e.store.LabelOnlyVersion() != labelVer {
		if result, kept, open, err = e.mainPass(text, found); err != nil {
			return "", nil, err
		}
	}

	// Unconditional final pass: re-scan the block patterns against the
	// already-substituted output; see blockListSafetyPass's doc comment
	// for why this needs to exist as a SEPARATE pass rather than relying
	// on resolveOverlaps above to have already handled it.
	result, err = e.blockListSafetyPass(result, open)
	if err != nil {
		return "", nil, err
	}

	// Names written with escaped dots, after the passes above so that
	// they see the text as given: a detector that matched a whole value
	// containing such a name ("password=foo\.bar") has replaced it, and
	// must not find a token in it instead (see tokenizeEscapedDots).
	if hasDotForm(result) {
		var keptEsc []string
		result, keptEsc, err = e.tokenizeEscapedDots(result)
		if err != nil {
			return "", nil, err
		}
		kept = append(kept, keptEsc...)
	}

	if hasLDAPName(result) {
		var keptNames []string
		result, keptNames, err = e.tokenizeLDAPNames(result)
		if err != nil {
			return "", nil, err
		}
		kept = append(kept, keptNames...)
	}

	// Last: the name in front of an "@" whose domain was cut off but
	// still got replaced; see cutEmailLocalPass.
	result, err = e.cutEmailLocalPass(result)
	if err != nil {
		return "", nil, err
	}

	e.cache.put(key, result, kept, gen, labelVer)
	return result, kept, nil
}

// anyKnownNow reports whether any of kept, the path-segment domains and
// version-shaped networks a cached result left as plain text (see
// PreserveIfUnknown), has a token
// now. Such a result is exact only while none of them does: the first
// one minted anywhere turns that text's copy of it into a token too.
// The store only gains values between two equal generations (a removal
// bumps the generation), so checking these few values is all a hit needs.
func (e *Engine) anyKnownNow(kept []string) bool {
	for _, real := range kept {
		if key, ok := strings.CutPrefix(real, needKey); ok {
			if e.needMetNow(key) {
				return true
			}
			continue
		}
		if name, ok := strings.CutPrefix(real, domainKey); ok {
			if e.isKnownDomain(name) {
				return true
			}
			continue
		}
		if _, ok := e.store.LookupToken(real); ok {
			return true
		}
	}
	return false
}

// applyDetections substitutes every detection in dets (already
// allow-filtered, settled and overlap-resolved by the caller) into text,
// minting whatever tokens are new. Factored out of Tokenize so
// blockListSafetyPass's final pass can reuse the exact same
// mint/format/debug-log path rather than a second, subtly-divergent copy
// of it.
func (e *Engine) applyDetections(text string, dets []Detection) (result string, err error) {
	result, _, err = e.applyDetectionsOpen(text, dets)
	return result, err
}

// applyDetectionsOpen is applyDetections that also returns, in result's
// coordinates, the parts of each replacement that are the input's own
// text passed through unchanged: the subdomain labels a domain keeps in
// front of its token ("zorblax." in "zorblax.tok<hex>.com"). They sit
// inside the replacement's registered span but no token covers them;
// they are what blockListSafetyPass may still rewrite (see
// filterInsideTokens). Everything else in a replacement is this tool's
// own output, which the restore expects exactly as written.
func (e *Engine) applyDetectionsOpen(text string, dets []Detection) (result string, open []tokenstore.Span, err error) {
	var sb strings.Builder
	last := 0
	for _, d := range dets {
		if d.Start < last {
			continue // inside the one before, which was made longer
		}
		also := d.also
		d = e.writtenCase(e.asFirstSeen(d, text), text)
		shown := len(d.Lookups)
		lookups := append(d.Lookups[:shown:shown], also...)
		dbg := e.debug.Load()
		wantNewValueLog := dbg.Enabled(debuglog.NewValues) // nil-safe; see Logger.Enabled
		newlyMinted := make([]bool, len(lookups))
		if wantNewValueLog {
			for i, lk := range lookups {
				_, alreadyKnown := e.store.LookupToken(lk.Real)
				newlyMinted[i] = !alreadyKnown
			}
		}

		reals := make([]string, len(lookups))
		types := make([]tokenstore.EntityType, len(lookups))
		for i, lk := range lookups {
			reals[i] = lk.Real
			types[i] = e.typeToMint(lk)
			if lk.was != "" {
				if _, ok := e.store.LookupToken(lk.was); ok {
					reals[i] = lk.was
				}
			}
		}
		buildSpan := func(toks []string) string {
			if d.Format != nil {
				return d.Format(toks[:shown])
			}
			return toks[0]
		}
		// Mints whatever tokens are new AND registers the resulting
		// wire-visible span (not just the bare stored token; see the
		// comment on dbg.NewValue below for why those differ) in ONE
		// call, before any of it is written into the outbound request,
		// i.e. before Claude ever sees it. See
		// tokenstore.Store.MintAndRegisterSpan's doc comment for why this
		// is one bbolt transaction rather than one per lookup plus a
		// separate one for the span, and tokenstore.spanTrie's doc
		// comment for why registering it here makes the set complete by
		// construction for SafeFlushPoint's purposes. A failure here
		// fails the whole call rather than silently tokenizing without
		// it: an unregistered span is a real gap in streaming-safety
		// coverage, not something to paper over.
		tokens, mintErr := e.store.MintAndRegisterSpan(reals, types, buildSpan)
		if mintErr != nil {
			return "", nil, fmt.Errorf("tokenize %q: %w", text[d.Start:d.End], mintErr)
		}
		replacement := buildSpan(tokens)
		// NewValue is logged AFTER Format runs (not inside the mint loop
		// above) specifically so it can carry the actual wire-visible
		// substitution alongside the bare stored key: a domain's key
		// alone ("tok6a44f00e1999f85d") is missing the preserved real
		// suffix ("tok6a44f00e1999f85d.co") that's what's actually
		// visible on the wire, and is what you'd grep a Full-tier body
		// dump for to find this mint event.
		for i, lk := range lookups {
			if newlyMinted[i] {
				dbg.NewValue(string(lk.Type), lk.Real, tokens[i], replacement)
			}
		}
		// Logged once per detection (not per lookup), using the actual
		// matched span and the actual visible substituted text; see
		// above for why bare stored keys aren't logged directly.
		// entity_type uses the first lookup's type: exact for
		// single-lookup detections (domain, IP, credential, ...);
		// for the rare multi-lookup case (email: local part + domain)
		// it's the primary/whole-value type, a reasonable label since
		// the logged text itself already carries the full picture.
		dbg.Replacement("tokenize", string(d.Lookups[0].Type), text[d.Start:d.End], replacement)
		sb.WriteString(text[last:d.Start])
		open = appendKeptPrefixes(open, sb.Len(), text[d.Start:d.End], replacement)
		sb.WriteString(replacement)
		last = d.End
	}
	sb.WriteString(text[last:])
	return sb.String(), open, nil
}

// asFirstSeen changes a match whose value is known as another kind: an email
// address that was first a password or a block entry, or the other way
// round. The value keeps its one placeholder, which has to be written the
// way it stands for the value: that of an email address is only the name
// in front of the "@", any other is the whole.
func (e *Engine) asFirstSeen(d Detection, text string) Detection {
	real, typ := d.Lookups[0].Real, d.Lookups[0].Type
	if !strings.Contains(real, "@") {
		return e.numberAsFirstSeen(d, text[d.Start:d.End])
	}
	token, ok := e.store.LookupToken(real)
	if !ok {
		return d
	}
	isEmail := strings.HasPrefix(token, tokenstore.TokenEmailLocalPrefix)
	switch {
	case typ == tokenstore.EntityEmailLocal && !isEmail:
		if end := d.Start + len(real); end <= len(text) && strings.EqualFold(text[d.Start:end], real) {
			return Detection{Start: d.Start, End: end, Lookups: d.Lookups[:1]}
		}
		// The domain was cut off; see cutEmailLocalPass. A key of its own.
		at := strings.LastIndexByte(real, '@')
		d.Lookups = append([]lookup{{Real: real[:at] + "@ " + real[at+1:], Type: typ}}, d.Lookups[1:]...)
	case typ != tokenstore.EntityEmailLocal && isEmail && d.Format == nil && len(d.Lookups) == 1:
		dets, err := (emailDetector{}).Detect(text[d.Start:d.End])
		dets = slices.DeleteFunc(dets, func(d Detection) bool { return d.need != nil && !d.need.orElse }) // a name alone
		if err != nil || len(dets) != 1 || dets[0].Start != 0 {
			return d
		}
		email := dets[0]
		if email.End != d.End-d.Start && !isConsumerMail[strings.ToLower(text[d.Start+email.End+1:d.End])] {
			return d
		}
		email.Start, email.End = d.Start, d.Start+email.End
		return email
	}
	return d
}

// appendKeptPrefixes adds to open, offset by at, the labels replacement
// keeps unchanged from orig at its start and, for an email, at the
// start of its host after the "@".
func appendKeptPrefixes(open []tokenstore.Span, at int, orig, replacement string) []tokenstore.Span {
	if n := keptPrefixLen(orig, replacement); n > 0 {
		open = append(open, tokenstore.Span{Start: at, End: at + n})
	}
	i, j := strings.LastIndexByte(orig, '@'), strings.LastIndexByte(replacement, '@')
	if i >= 0 && j >= 0 {
		if n := keptPrefixLen(orig[i+1:], replacement[j+1:]); n > 0 {
			open = append(open, tokenstore.Span{Start: at + j + 1, End: at + j + 1 + n})
		}
	}
	return open
}

// keptPrefixLen is the length of the whole dot-separated labels that
// replacement starts with unchanged from orig, the matched text it
// replaces (ASCII case ignored: the domain detector writes kept labels
// in lower case). It stops at the last "." before the first changed
// byte, so a label the replacement altered, a token or an address
// placeholder, is never part of it.
func keptPrefixLen(orig, replacement string) int {
	n := 0
	for n < len(orig) && n < len(replacement) && asciiLower(orig[n]) == asciiLower(replacement[n]) {
		n++
	}
	if n == len(replacement) {
		return 0 // nothing replaced: not a kept prefix
	}
	return strings.LastIndexByte(replacement[:n], '.') + 1
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// blockListSafetyPass is an unconditional final backstop: after every
// other detector has run and resolveOverlaps has picked winners among
// overlapping matches, re-scan JUST the block-list patterns against the
// already-substituted output text (not the original input) and redact
// any surviving literal match.
//
// Why this needs to exist as its own pass rather than being handled by
// resolveOverlaps: a block-list detection can lose the overlap race
// against an earlier-starting built-in detection whose OWN substitution
// doesn't actually cover the full span it claims. For example, the domain
// detector only ever tokenizes the single label immediately before the
// recognized public suffix, but its Detection.Start/End spans the WHOLE
// matched hostname. For a multi-level hostname where a block-listed
// value (a customer's own name, say) sits in a label further left than
// that (e.g. an Akamai CNAME target shaped like
// "www.<customer>.<edge-hash>.edgekey.net"), the domain detection's
// wider span suppresses the block detection for "<customer>" even though
// the domain detection's own Format never touches that part of the
// string, leaving the real name in the output untouched.
//
// Giving block-list detections blanket priority over any overlapping
// built-in one would also close this gap, but at the cost of
// downgrading EVERY domain that happens to overlap a block rule to the
// block detector's fully-opaque token format on every occurrence, not
// just the buggy one, losing the subdomain/TLD structure Claude's
// reasoning benefits from. This pass avoids that entirely: it only ever
// looks at what's LEFT in the output
// after every other detector already had its correct chance. For every
// correctly-handled occurrence, the block pattern no longer matches at
// all (the literal text is already gone), so this is a no-op; it only
// fires on genuine survivors. See
// TestEngine_BlockListSafetyPass_CatchesOrgNameInPreservedSubdomainLabel.
//
// open is the main pass's applyDetectionsOpen result for text: the only
// parts of its replacements this pass may rewrite.
func (e *Engine) blockListSafetyPass(text string, open []tokenstore.Span) (string, error) {
	rules := e.blockRules()
	if len(rules.patterns) == 0 {
		return text, nil // no block list configured -- nothing to backstop, skip the scan entirely
	}

	dets, err := rules.Detect(text)
	if err != nil {
		return "", err
	}
	// filterAllowed and filterAlreadyTokenized both apply here too,
	// exactly as they do for the main pass in Tokenize -- allow always
	// wins over block (see
	// TestBuiltinAllowlist_BlockAddDoesNotOverridePerValue), and this
	// pass is JUST as capable of matching a fragment inside an
	// already-minted token (of any entity type, including one freshly
	// minted earlier in this SAME Tokenize call's main pass, already
	// registered by the time this runs) as the main pass's block
	// detections were -- see filterAlreadyTokenized's doc comment. That
	// precedence/protection can't be allowed to quietly differ between
	// the two passes.
	dets = e.filterAllowed(dets, text)
	dets = e.filterInsideTokens(dets, text, open)
	if len(dets) == 0 {
		return text, nil
	}
	dets = e.resolveBlocked(dets, text) // in case two block patterns overlap each other
	return e.applyDetections(text, dets)
}

// mainPass adds the known-value search to what the detectors found, and
// substitutes the result; see settle for kept and applyDetectionsOpen for
// open. found is what the detectors found, which is the same in every pass.
func (e *Engine) mainPass(text string, found scanned) (string, []string, []tokenstore.Span, error) {
	dets := e.withKnown(text, found)
	dets, kept := e.settle(e.filterAlreadyTokenized(dets, text), nil)
	dets, keptEncoded, err := e.addBase64(dets, text)
	if err != nil {
		return "", nil, nil, err
	}
	result, open, err := e.applyDetectionsOpen(text, e.resolveBlocked(dets, text))
	return result, append(kept, keptEncoded...), open, err
}

// domainBackstopPass replaces the operator's --domain values where they
// sit as labels inside another host (see NewDomainBackstop), before the
// main pass. Done first because the main pass would otherwise take the
// whole host as one domain under its own registrable part (edgekey.net,
// cloudflare.net) and keep, or mangle, the client's labels in it.
func (e *Engine) domainBackstopPass(text string) (string, error) {
	var dets []Detection
	for _, d := range *e.detectors.Load() {
		if b, ok := d.(domainBackstop); ok {
			dets = append(dets, b.backstopDetections(text)...)
		}
	}
	if len(dets) == 0 {
		return text, nil
	}
	dets = e.filterAllowed(dets, text)
	dets = e.filterAlreadyTokenized(dets, text)
	if len(dets) == 0 {
		return text, nil
	}
	// A password that has the domain in it is replaced whole, by the main
	// pass. With the domain in it replaced, the rest of it would be left. A
	// name inside the domain, known by itself, is none.
	all, err := e.allDetections(text)
	if err != nil {
		return "", err
	}
	all, _ = e.settle(e.filterAlreadyTokenized(all, text), nil)
	var cut []Detection
	won := e.resolveBlocked(all, text)
	secrets := slices.DeleteFunc(slices.Clone(won), func(d Detection) bool { return isHostType(d.Lookups[0].Type) })
	dets = slices.DeleteFunc(dets, func(d Detection) bool {
		return slices.ContainsFunc(overlapping(secrets, d.Start, d.End), func(s Detection) bool {
			return !isNameType(s.Lookups[0].Type) || s.Start < d.Start || s.End > d.End
		})
	})
	dets = resolveOverlaps(dets)
	for _, d := range won { // a block entry cut by one goes with it, see resolveBlocked
		if isBlocked(d) && slices.ContainsFunc(overlapping(dets, d.Start, d.End), func(k Detection) bool {
			if d.End <= k.End && d.Start < k.Start && mailNameAtRe.MatchString(text[d.Start:k.Start]) {
				return false // the end of an address, whose name cutEmailLocalPass replaces whole
			}
			return d.Start < k.Start || d.End > k.End
		}) {
			cut = append(cut, d)
		}
	}
	return e.applyDetections(text, e.resolveBlocked(append(dets, cut...), text))
}

// mailNameAtRe is the name of an email address, or the end of one, with its "@".
var mailNameAtRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@$`)

// cutEmailLocalRe finds "name@" directly followed by a domain token or a
// block-list token, in text that has already been through every other
// pass. Group 1 is the name, group 2 the token. The "@" may also be
// written encoded, as in a URL ("jdoe%40acme.com"; "%2540" when encoded
// twice) or HTML ("jdoe&#64;acme.com"), where the email detector does
// not see an address at all and only the domain gets replaced. The name
// may have its dots escaped, as in a regex ("jane\.roe@acme\.com").
var cutEmailLocalRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9._%+\-])((?:[A-Za-z0-9._%+\-]|\\{1,2}[.+])*[A-Za-z0-9](?:[A-Za-z0-9._%+\-]|\\{1,2}[.+])*?)(?:@|\[@\]|\[at\]|%(?:25)?40|&#0*64;|&#[xX]0*40;|&commat;)(` +
	regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}|` +
	blockedShape + `)`)

// cutEmailLocalPass replaces the name of an email address whose domain
// is not a complete domain but was still replaced. Output that cuts
// values into fixed-length pieces (SQL injection dumps do) gives
// "jane.roe@acmecorp-fix": the email detector skips it, because
// "acmecorp-fix" has no TLD, and only the block rule for "acmecorp"
// fires, so "jane.roe@" would reach the model as written.
//
// It acts only where another pass has already decided that what follows
// the "@" is sensitive, so a cut address at a domain nobody flagged is
// still left alone, as are versions, decorators and other "x@y" text.
// The name is keyed by "name@" plus the token's real value: for a domain
// token that is the registrable domain, which gives the same key, and so
// the same token, as the whole address would have.
func (e *Engine) cutEmailLocalPass(text string) (string, error) {
	// Both token kinds cutEmailLocalRe takes start with "tok"; the regex
	// itself can't skip ahead, so most text is ruled out here.
	if !strings.Contains(text, "@"+tokenstore.TokenDomainPrefix) && !strings.Contains(text, "40"+tokenstore.TokenDomainPrefix) &&
		!strings.Contains(text, ";"+tokenstore.TokenDomainPrefix) && !strings.Contains(text, "]"+tokenstore.TokenDomainPrefix) {
		return text, nil
	}
	matches := cutEmailLocalRe.FindAllStringSubmatchIndex(text, -1)
	if matches == nil {
		return text, nil
	}
	var dets []Detection
	for _, m := range matches {
		start, end := m[2], m[3]
		if start > 0 && text[start-1] == '\\' {
			switch text[start] {
			case '.', '+':
				continue // the "\.com" of the address before ("a@b\.com@c"), not a name
			case 'n', 'r', 't':
				start++ // the letter of a written line break or tab
			default:
				start += afterWrittenRune(text[start:end])
			}
			if start == end {
				continue
			}
		}
		local := text[start:end]
		if ownEmailLocalTokenRe.MatchString(strings.ToLower(local)) {
			continue // already a token
		}
		if orig := e.Detokenize(local); orig != local {
			// The name runs on from another value, already replaced:
			// "198.18.0.3_jane.roe@". What is stored must hold no
			// placeholder, so it is all put back and replaced as one.
			if !e.leavesWords(local) {
				continue // nothing but placeholders
			}
			local = orig
		} else {
			local = lowerAddress(local)
		}
		real, _, ok := e.realOf(text[m[4]:m[5]])
		if !ok {
			continue // not one of this store's tokens
		}
		dets = append(dets, simpleDetection(start, end, local+"@"+strings.ToLower(strings.ReplaceAll(real, "@", " ")), tokenstore.EntityEmailLocal))
	}
	dets = e.filterAllowed(dets, text)
	if len(dets) == 0 {
		return text, nil
	}
	return e.applyDetections(text, dets)
}

// leavesWords reports whether s holds a letter or digit outside the
// placeholders in it.
func (e *Engine) leavesWords(s string) bool {
	covered := make([]bool, len(s))
	mark := func(start, end int) {
		for i := start; i < end; i++ {
			covered[i] = true
		}
	}
	for _, sp := range e.store.AlreadyTokenizedSpans(s) {
		mark(sp.Start, sp.End)
	}
	for _, sp := range coreMatches(escapedDotRunCore, s) {
		if run := s[sp.start:sp.end]; e.Detokenize(run) != run {
			mark(sp.start, sp.end)
		}
	}
	for i := range len(s) {
		if !covered[i] && isAlnumByte(s[i]) {
			return true
		}
	}
	return false
}

// collectDetections runs every active detector concurrently, one
// goroutine each, then merges their results. This is the main cost
// driver for Tokenize on any non-trivial input: every detector does its
// own full regex pass over the whole text regardless of whether it's
// likely to find anything (see the package doc comment: a loose
// candidate regex plus precise validation, not a single combined
// grammar), so scanning cost scales with detector count, not just text
// size, so running all ~37 detectors' regex passes concurrently rather
// than sequentially avoids paying that cost serially on every single
// Tokenize call (see BenchmarkTokenize_* in engine_bench_test.go). Safe
// to parallelize because every Detector implementation is a pure
// function of its `text` argument alone (see the Detector
// interface doc comment): no shared mutable state, no detector reads
// another's output, so nothing here needs synchronization beyond
// collecting each goroutine's own result into its own slice slot.
//
// resolveOverlaps (Tokenize's next step) sorts everything it receives by
// position anyway, so the ORDER detections are merged in here was never
// significant for correctness; goroutine completion order affecting
// merge order changes nothing a caller could observe.
func (e *Engine) collectDetections(text string) ([]Detection, error) {
	detectors := *e.detectors.Load()
	results := make([][]Detection, len(detectors))
	errs := make([]error, len(detectors))

	var wg sync.WaitGroup
	wg.Add(len(detectors))
	for i, d := range detectors {
		go func(i int, d Detector) {
			defer wg.Done()
			defer panicAsError(&errs[i])
			results[i], errs[i] = d.Detect(text)
		}(i, d)
	}
	wg.Wait()

	var total int
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("detector failed: %w", err)
		}
		total += len(results[i])
	}

	all := make([]Detection, 0, total)
	for _, found := range results {
		all = append(all, found...)
	}
	return all, nil
}

// panicAsError makes a panic in a goroutine of the scan its error. Nothing
// else catches it there: it would end the process, not the one request.
func panicAsError(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("panic: %v", r)
	}
}

// filterAllowed drops every Detection with at least one Lookup whose
// Real value matches an allow-list pattern (see SetAllowPatterns). For a
// host with an IPv4 address in it, the domain and the address are
// decided separately.
//
// A domain Lookup holds only the registrable domain, so on its own an
// allow entry for "mylab.internal" covers every host under it while one
// for a single host, "box.mylab.internal", matched nothing at all. For
// a detection that carries a domain, the host it matched (the part after
// any "@") is therefore checked too, so a host entry covers that host.
// Only literal entries are compared with the host (see allowSet.hosts).
func (e *Engine) filterAllowed(dets []Detection, text string) []Detection {
	set := e.allowPatterns.Load()
	if len(set.patterns) == 0 {
		return dets
	}
	matches := set.matches
	out := dets[:0]
	for _, d := range dets {
		// A host with an address in it carries two values, and allowing
		// one says nothing about the other: an allowed network leaves the
		// domain to replace, an allowed domain leaves the address. Only
		// an entry for that very host covers both.
		ip := d.hostIP
		if ip != nil && (matches(ip.network, tokenstore.EntityIPNetwork) ||
			set.covers(simpleDetection(0, 0, ip.network, tokenstore.EntityIPNetwork), ip.written)) {
			d, ip = ip.without, nil
		}
		allowed, whole := set.covers(d, text[d.Start:d.End]), false
		hasDomain := false
		for _, lk := range d.Lookups {
			if lk.Type == tokenstore.EntityDomain {
				hasDomain = true
			}
			if ip != nil && lk.Type == tokenstore.EntityIPNetwork {
				continue // decided above
			}
			if matches(lk.Real, lk.Type) || lk.was != "" && matches(lk.was, lk.Type) {
				allowed = true
				break
			}
		}
		if (!allowed || ip != nil) && hasDomain && d.Start >= 0 && d.End <= len(text) && d.Start < d.End {
			host := text[d.Start:d.End]
			if at := strings.LastIndexByte(host, '@'); at >= 0 {
				host = host[at+1:]
			}
			if set.hosts[strings.ToLower(host)] {
				allowed, whole = true, true
			}
		}
		switch {
		case !allowed:
			out = append(out, d)
		case ip != nil && !whole:
			if only, ok := ip.alone(d, text); ok {
				out = append(out, only)
			}
		}
	}
	return out
}

// filterAlreadyTokenized drops any detection whose span overlaps a
// span this store has ALREADY registered as a real, minted wire token,
// of any entity type, not just the detector that produced this
// detection's own.
//
// Every built-in detector already refuses to re-match its OWN token
// shape (e.g. domainDetector's isOwnDomainToken), but that only
// protects a detector against its own output; nothing otherwise stops
// one detector from matching a substring INSIDE a DIFFERENT entity's
// already-minted token, once that token is sitting in resent
// conversation history and gets re-scanned on a later Tokenize call.
// This is a normal occurrence, not a rare one: history is resent every
// turn, and tokenize_cache is generation-keyed, so adding a new
// rules.json block entry mid-engagement invalidates the cache and
// forces a full re-scan of everything already tokenized so far. A
// short block-listed word that happens to be valid hex (ordinary
// English words like "cafe"/"face"/"beef" all are) can land inside
// another domain token's random hex and splice a new opaque token into
// the middle of the old one, corrupting it. The same class of
// collision reaches built-in detectors too, not just the block
// detector: tok-blocked-<32hex> tokens of v1.0.0 are exactly MD5 length, so a
// hash-related keyword (e.g. "NTLM hash") appearing near an
// already-blocked term can let hashDetector re-claim the block token's
// own hex body as if it were a real password hash.
//
// Scoped to every detector rather than just the block detector, since
// the hash case above shows a built-in detector is exposed to this
// too, and there's no principled shape/keyword-based way to declare only
// operator-authored patterns at risk. Checked against tokenstore's
// spanTrie (the exact set of wire spans this engine has actually
// minted, not a shape/pattern guess), so this can only ever remove a
// detection that's provably already one of this tool's own tokens; it
// can never suppress a detection for genuinely new, real content that
// merely resembles a token shape.
func (e *Engine) filterAlreadyTokenized(dets []Detection, text string) []Detection {
	spans := e.store.AlreadyTokenizedSpans(text)
	if len(spans) == 0 {
		return dets
	}
	out := dets[:0]
	for _, d := range dets {
		overlaps := false
		for _, s := range spans {
			if d.Start < s.End && s.Start < d.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, d)
		}
	}
	return out
}

// filterInsideTokens is filterAlreadyTokenized for the safety pass. A
// registered span can hold real text as well as tokens: a domain keeps
// the labels left of the one it replaces ("zorblax.tok<hex>.com" for
// zorblax.somevendor.com), so dropping every hit that overlaps a span
// would let a block-listed name in such a label through. A hit inside a
// span is therefore kept only when it lies wholly in open, the text the
// main pass passed through unchanged (see applyDetectionsOpen). The rest
// of a span, its tokens and the real text a token keeps after it (a
// public suffix such as "bank.in", an address's host number), is this
// tool's own output: rewriting any of it breaks the restore, so a hit
// that touches it is dropped, exactly as filterAlreadyTokenized does.
func (e *Engine) filterInsideTokens(dets []Detection, text string, open []tokenstore.Span) []Detection {
	spans := e.store.AlreadyTokenizedSpans(text)
	if len(spans) == 0 {
		return dets
	}
	out := dets[:0]
	for _, d := range dets {
		keep := true
		for _, s := range spans {
			if d.Start < s.End && s.Start < d.End && !withinAny(d, open) {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	return out
}

func withinAny(d Detection, spans []tokenstore.Span) bool {
	for _, s := range spans {
		if s.Start <= d.Start && d.End <= s.End {
			return true
		}
	}
	return false
}

// resolveOverlaps sorts detections by start position (longest match first
// among ties) and greedily keeps only non-overlapping ones: later,
// shorter, or later-starting matches that overlap an already-accepted
// span are dropped. This naturally gives priority to more specific
// matches (e.g. a full email address) over a broader one that happens to
// start at the same or a later position (e.g. just the domain within
// that email) without needing explicit per-detector priority.
//
// A block-list detection losing to a built-in one that covers it here (for
// one that covers a part of it, see resolveBlocked)
// is safe specifically because splitDomain (domainsplit.go) guarantees
// the built-in domain detector's own substitution always replaces
// whatever it identifies as the organization label in full; see
// TestSplitDomain_DoubledTLDSuffix for the concrete case (a doubled TLD)
// that would defeat that guarantee if not fixed at the source rather
// than papered over here. Giving block-list detections blanket priority
// here instead would also close the same gap, but at the cost of
// silently downgrading every domain that happens to also match a block
// rule to the block detector's fully-opaque token format, discarding the
// subdomain/TLD structure Claude's reasoning benefits from, on every
// single occurrence, not just the rare buggy one. Fixing the actual
// mis-splitting at its source keeps that structure intact.
// Two detectors can also produce byte-identical spans, not just
// overlapping ones: a real GitHub PAT written as "api_key: ghp_..." is
// claimed by githubTokenDetector and bearerDetector alike, over exactly
// the same start and length. Both redact it, so nothing leaks either
// way, but they give it different entity types and so different
// placeholder shapes, and the sort has to break that tie somehow. The
// sort is STABLE so the answer is a property of the code rather than of
// pivot choices inside the sort: collectDetections merges each
// detector's results in detector-list order (results[i] is indexed by
// detector index, so goroutine completion order doesn't affect it), and
// stability preserves that, letting the earlier entry in
// DefaultCategorizedDetectors win.
//
// Of two that find one secret by a label, the one that knows its kind wins.
func resolveOverlaps(dets []Detection) []Detection {
	slices.SortStableFunc(dets, func(a, b Detection) int {
		if c := cmp.Compare(a.Start, b.Start); c != 0 {
			return c
		}
		if a.exact != b.exact {
			if a.exact {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.End-b.Start, a.End-a.Start); c != 0 {
			return c // longest match first
		}
		if a.Lookups[0].Type == tokenstore.EntityBearerToken && b.Lookups[0].Type == tokenstore.EntityBearerToken {
			return cmp.Compare(b.Lookups[0].label, a.Lookups[0].label) // one with a label first
		}
		return 0
	})

	accepted := make([]Detection, 0, len(dets))
	lastEnd := -1
	for _, d := range dets {
		if d.Start >= lastEnd {
			accepted = append(accepted, d)
			lastEnd = d.End
		}
	}
	return accepted
}

// Every detokenize pattern below (domainTokenCore, emailLocalTokenCore,
// tokenPatterns, intlPhoneTokenRe) that anchors on a leading boundary at
// all uses the same underscore-safe boundary as domainLabelUnicodeRe in unicode_domain.go
// (never a bare \b) and no trailing one. Both asymmetries were found
// from real leaks:
//
//   - Leading: RE2's \b treats "_" as a word character, so a token glued
//     onto a preceding identifier via underscore (e.g. a locally-created
//     filename like "hdr_tok<hex>.com", a genuinely common pattern) never
//     got a \b to fire on, and detokenization silently skipped it
//     entirely: the raw token, not the real value, reached the
//     operator's own terminal. RE2 has no lookbehind, so the boundary is
//     checked in code on the character before each match; see
//     boundaryCore in detokenize_gate.go.
//   - Trailing: a model reusing an already-known token to construct a new
//     compound identifier (e.g. taking a known "tok-blocked-<hash>" for
//     "widgetcorp" and writing "tok-blocked-<hash>subsidiary.example" to
//     mean "widgetcorpsubsidiary.example", with no separator) glues more
//     word characters directly onto the token's end. A trailing \b there
//     means the WHOLE match silently fails and the raw token leaks
//     straight through un-replaced. Safe to drop entirely (not just
//     replace) specifically because every one of these patterns' variable
//     part is a FIXED, EXACT count ({16} hex, {32} hex, {4} digits, ...;
//     a block entry's has two, see blockedShape),
//     and that exact count is already an unambiguous stopping point on its
//     own, so \b was never load-bearing for correctness there, only for a
//     false safety margin that broke real cases. False-positive risk from
//     dropping it is negligible: matching a fixed-length run of this many
//     hex/digit characters that ISN'T actually one of this tool's own
//     minted tokens by coincidence is astronomically unlikely.
//
// domainTokenCore matches just the org-token itself, "tok" + 16 hex chars,
// with none of its trailing preserved-suffix labels captured. Unlike
// the other token patterns below, the domain token needs custom
// detokenize logic (see detokenizeDomainTokens), because the number of
// trailing labels to consume (".com" is one, ".co.uk" is two) depends on
// the real value being restored, not on anything visible in the token
// text itself.
var domainTokenCore = splitBoundary(`\b` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}`)

// emailLocalTokenCore also needs custom handling, not the generic
// tokenPatterns loop: its stored "real" value is the FULL lowercased
// email address, not just the local part (see redact.emailDetector;
// keying by the whole address is what stops two different mailboxes at
// different organizations from colliding), so a naive substitution of
// the looked-up value in place of just the local-part span would paste
// the whole "local@domain" where only "local" belongs, duplicating the
// domain that the domain-token pass already restored beside it.
var emailLocalTokenCore = splitBoundary(`\b` + regexp.QuoteMeta(tokenstore.TokenEmailLocalPrefix) + `[0-9a-f]{12}`)

// The same two in capitals. A model writes a Kerberos realm or a Windows
// domain that way. Only the full length counts, and only one that is in
// the store, so no ordinary text is touched.
var (
	upperDomainTokenCore = boundaryCore{re: regexp.MustCompile(`TOK[0-9A-F]{16}`), boundary: true}
	upperEmailLocalCore  = boundaryCore{re: regexp.MustCompile(`USER-[0-9A-F]{12}`), boundary: true}
)

// tokenPatterns match this tool's own generated token formats that are
// fully self-contained: a match is the whole token. Domain, email-local,
// IPv4, IPv6, and international-phone tokens are NOT here: those carry a
// preserved-structure piece of variable length or position (see the
// dedicated detokenizeXxx methods below) that a single fixed-shape
// pattern can't express.
var tokenPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenJWTPrefix) + `[0-9a-f]{8}\.[0-9a-f]{32}\.[0-9a-f]{32}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenBearerPrefix) + `[0-9a-f]{32}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenAWSKeyPrefix) + `[0-9A-F]{12}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenAWSSecretKeyPrefix) + `[0-9a-f]{32}`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenPEMKeyBeginMarker) + `[0-9a-f]{48}` + regexp.QuoteMeta(tokenstore.TokenPEMKeyEndMarker)),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenMACPrefix) + `[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenPANPrefix) + `\d{4}[A-Z]`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenGitHubPrefix) + `[0-9a-f]{32}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenGitLabPrefix) + `[0-9a-f]{16}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenSlackTokenPrefix) + `[0-9a-f]{8}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenSlackWebhookMarker) + `[0-9a-f]{32}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenStripePrefix) + `[0-9a-f]{16}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenGoogleAPIKeyPrefix) + `[0-9a-f]{28}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenNPMPrefix) + `[0-9a-f]{32}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenConnStringMarker) + `[0-9a-f]{24}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenTwilioSIDPrefix) + `[0-9a-f]{30}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenSendGridPrefix) + `[0-9a-f]{20}\.[0-9a-f]{40}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenDigitalOceanPrefix) + `[0-9a-f]{60}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenCloudflarePrefix) + `[0-9a-f]{44}`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenAzureStorageKeyPrefix) + `[0-9a-f]{60}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenArtifactoryPrefix) + `[0-9a-f]{60}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenDockerHubPrefix) + `[0-9a-f]{28}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenCircleCIPrefix) + `[0-9a-f]{18}_[0-9a-f]{40}`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenTerraformPrefix) + `[0-9a-f]{60}`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenSnykPrefix) + `[0-9a-f]{12}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenBitbucketPrefix) + `[0-9a-f]{40}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenVaultPrefix) + `[0-9a-f]{100}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenOpenAIPrefix) + `[0-9a-f]{20}` + regexp.QuoteMeta(tokenstore.TokenOpenAIMarker) + `[0-9a-f]{20}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenAnthropicPrefix) + `[0-9a-f]{88}AA`),
	regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(tokenstore.TokenRazorpayPrefix) + `[0-9a-f]{10}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenItsdangerousPrefix) + `[0-9a-f]{32}`),
	regexp.MustCompile(`\btok-(?:` + strings.Join(tokenstore.SecretKinds, "|") + `)-[0-9a-f]{32}`),
	// The other prefixes of a key; see tokenstore.KeyType. Each begins with
	// fixed text, which is what makes the search quick.
	regexp.MustCompile(`\bA(?:SIA|IDA|ROA|IPA|NPA|NVA|PKA)FAKE[0-9A-F]{12}`),
	regexp.MustCompile(`\bgh[ousr]_FAKE[0-9a-f]{32}`),
	regexp.MustCompile(`\bgithub_pat_FAKE[0-9a-f]{32}`),
	regexp.MustCompile(`\bxox[par]-9999999999-9999999999-FAKE[0-9a-f]{8}`),
	regexp.MustCompile(`\bsk_test_FAKE[0-9a-f]{16}`),
	regexp.MustCompile(`\brk_(?:live|test)_FAKE[0-9a-f]{16}`),
	regexp.MustCompile(`\bwhsec_FAKE[0-9a-f]{16}`),
	regexp.MustCompile(`(?i)\brzp_test_FAKE[0-9a-f]{10}`),
	regexp.MustCompile(`\bCCIPRJ_FAKE[0-9a-f]{18}_[0-9a-f]{40}`),
	regexp.MustCompile(`\bSKFAKE[0-9a-f]{30}`),
	regexp.MustCompile(`\bgl(?:dt|rtr?|cbt|jsrt|ptt|ft|imt|agent|oas|wt|soat|ffct|hcat)-FAKE[0-9a-f]{16}`),
	regexp.MustCompile(`\bdo[or]_v1_FAKE[0-9a-f]{60}`),
	regexp.MustCompile(`\bdckr_oat_FAKE[0-9a-f]{28}`),
	regexp.MustCompile(`\bhvb\.FAKE[0-9a-f]{100}`),
	regexp.MustCompile(`\bcf(?:ut|k)_FAKE[0-9a-f]{44}`),
	regexp.MustCompile(`\bsk-(?:proj|svcacct|service)-FAKE[0-9a-f]{20}` + regexp.QuoteMeta(tokenstore.TokenOpenAIMarker) + `[0-9a-f]{20}`),
	regexp.MustCompile(`\bsk-ant-admin01-FAKE[0-9a-f]{88}AA`),
	// No leading boundary: a block rule matches inside a word ("acme" in
	// "myacme"), so this tool itself writes the token glued to letters
	// ("mytok-blocked-<hex>"), and with a boundary it was never restored.
	regexp.MustCompile(blockedShape),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenWinDomainPrefix) + `[0-9a-f]{12}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenWinUserPrefix) + `[0-9a-f]{12}`),
	// Nor here: a hash is found right behind a letter ("x$2b$12$...").
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenPasswordHashPrefix) + `[0-9a-f]{48}`),
	regexp.MustCompile(`\b` + regexp.QuoteMeta(tokenstore.TokenADMachineAccountPrefix) + `[0-9a-f]{12}\$`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenGPPCPasswordPrefix) + `[0-9a-f]{48}`),
	regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenPasswordPrefix) + `[0-9a-f]{24}`),
}

// blockedShape matches the placeholder of a block entry, with or without a
// label. Up to v1.0.0 it had
// 32 hex digits, and those already in a store stay. That form comes first,
// so that the start of a long one is not taken for a short one; realOf reads
// what looks like a long one but is a short one with hex letters behind it.
var blockedShape = regexp.QuoteMeta(tokenstore.TokenCustomBlockPrefix) + `(?:[a-z]{2,20}-[0-9a-f]{12}|[0-9a-f]{32}|[0-9a-f]{12})`

// realOf returns what the placeholder at the start of tok stands for, and its
// length. tok is a match of one of tokenPatterns.
func (e *Engine) realOf(tok string) (real string, n int, ok bool) {
	if real, ok = e.store.LookupReal(tok); ok {
		return real, len(tok), true
	}
	if n = len(tokenstore.TokenCustomBlockPrefix) + 12; len(tok) > n && strings.HasPrefix(tok, tokenstore.TokenCustomBlockPrefix) {
		real, ok = e.store.LookupReal(tok[:n])
	}
	return real, n, ok
}

// intlPhoneTokenRe matches a preserved-country-code international phone
// token: "+<real country code>-" + the opaque subscriber token. Like the
// domain case, the variable preserved piece (here, a PREFIX rather than a
// suffix) sits outside the actual stored token, so this can't be a single
// self-contained tokenPatterns entry: the subscriber token
// ("555-<4 digits>") is looked up on its own, and the real country code
// in the visible text is just carried through as literal text around it.
var intlPhoneTokenRe = regexp.MustCompile(`\+\d{1,3}-` + regexp.QuoteMeta(tokenstore.TokenIntlPhonePrefix) + `\d{4}`)

// ipNetworkTokenRe matches an IPv4 network-token immediately followed by
// its real, preserved host octet: "198.18.<net>.<host>" as a whole. The
// host octet's exact width (1-3 digits) is always present in the match
// itself, unlike the domain case, so no separate lookup-then-lookahead
// step is needed here.
//
// Group 1 is the network token as stored, in any of its three ranges
// (see tokenstore.ipNetworkToken): "198.18.<n>", "198.19.<n>" or
// "240.<a>.<b>". Group 2 is the host octet.
//
// It has no boundary of its own: it takes apart what ipNetworkTokenCores,
// which check for one, have matched.
var ipNetworkTokenRe = regexp.MustCompile(`((?:` +
	regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix) + `|` + regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix2) + `)\d{1,3}|` +
	regexp.QuoteMeta(tokenstore.TokenIPNetworkOverflowPrefix) + `\d{1,3}\.\d{1,3})\.(\d{1,3})`)

// ipv6TokenCandidateRe finds anything starting with the fixed IPv6 token
// prefix and greedily consumes the rest of a plausible address. Unlike
// the IPv4 case, this can't require a rigid group count: the visible
// text is in Go's canonical "::"-compressed form (see ipv6Detector's
// Format), and compression can merge zero groups straddling the
// network/host boundary, so the number of VISIBLE groups after the fixed
// prefix isn't fixed either. The fixed prefix itself is never compressed
// away ("fd00" and "c0de" are both non-zero), so it's a safe anchor;
// everything after it gets parsed properly by netip (see
// detokenizeIPv6Tokens) instead of pattern-matched.
var ipv6TokenCandidateRe = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(tokenstore.TokenIPv6NetworkPrefix) + `[0-9a-fA-F:]*`)

// Detokenize replaces every recognized token in text with its real value.
// It fails open by design: a token that isn't found in the store (should
// never happen in practice, since every token was minted by this same
// store) is left as literal text rather than erroring. That's the safe
// direction to fail: worst case is a broken command Claude Code runs
// against a fake hostname, which is visibly wrong to the operator, not a
// silent PII leak.
func (e *Engine) Detokenize(text string) string {
	if hasDotForm(text) {
		text = e.detokenizeEscapedDots(text)
	}
	return e.detokenizeText(text)
}

// escapedDotsRe finds a dotted name, for one written with its dots
// escaped, as in a regex or sed pattern ("portal\.acme\.com",
// "10\.20\.30\.40"), or escaped twice inside a JSON string, or defanged, as
// reports write a hostile host ("acme[.]com"). Hand-written ones often
// miss a dot ("10\.20.30\.40"), so each may be plain; a match with only
// plain dots is no concern of this pass. The detectors need plain dots, so
// such a name went out as written.
var escapedDotsRe = regexp.MustCompile(`[A-Za-z0-9-]+(?:` + dotForms + `[A-Za-z0-9-]+)+`)

const dotForms = `(?:\\{0,2}\.|` + encodedDot + `|\[\.\]|\[dot\])`

// encodedDot is a dot as in a link, or in a string of JSON or code.
const encodedDot = `%(?:25)?2[eE]|\\{1,2}(?:u002|x2)[eE]`

var dotFormRe = regexp.MustCompile(dotForms)

// hasDotForm reports whether text may hold a name for this pass.
func hasDotForm(text string) bool {
	return strings.Contains(text, `\.`) || strings.Contains(text, "[.]") || strings.Contains(text, "[dot]") || (strings.Contains(text, "2E") || strings.Contains(text, "2e")) && encodedDotRe.MatchString(text)
}

var encodedDotRe = regexp.MustCompile(encodedDot)

// dotFormRuns returns where text has a name for this pass: each match of
// escapedDotsRe with a dot that is not plain, without the end of an escape in
// front of it ("%40" in "%40acme%2Ecom").
func dotFormRuns(text string) (out [][2]int) {
	if !hasDotForm(text) {
		return nil
	}
	for _, m := range escapedDotsRe.FindAllStringIndex(text, -1) {
		if start := skipEscapeEnd(text, m[0]); hasDotForm(text[start:m[1]]) {
			out = append(out, [2]int{start, m[1]})
		}
	}
	return out
}

// skipEscapeEnd moves start behind the escape text[start-1] is the start of.
func skipEscapeEnd(text string, start int) int {
	if start == 0 {
		return start
	}
	rest := text[start:]
	switch text[start-1] {
	case '\\':
		if n := afterWrittenRune(rest); n > 0 {
			return start + n
		}
	case '%':
		if len(rest) > 4 && strings.HasPrefix(rest, "25") && isHexDigit(rest[2]) && isHexDigit(rest[3]) {
			return start + 4
		}
		if len(rest) > 2 && isHexDigit(rest[0]) && isHexDigit(rest[1]) {
			return start + 2
		}
	}
	return start
}

// splitDots returns name with plain dots, and each dot as it was written.
func splitDots(name string) (plain string, dots []string) {
	return dotFormRe.ReplaceAllString(name, "."), dotFormRe.FindAllString(name, -1)
}

// joinDots is the reverse: name with its dots written as in dots, in
// order. A name that now has another number of them can take them only if
// they are all alike; otherwise ok is false.
func joinDots(name string, dots []string) (written string, ok bool) {
	if strings.Count(name, ".") != len(dots) {
		for _, d := range dots {
			if d != dots[0] {
				return "", false
			}
		}
		return strings.ReplaceAll(name, ".", dots[0]), true
	}
	var b strings.Builder
	for _, d := range dots {
		label, rest, _ := strings.Cut(name, ".")
		b.WriteString(label + d)
		name = rest
	}
	b.WriteString(name)
	return b.String(), true
}

// tokenizeEscapedDots tokenizes each escapedDotsRe run with its dots
// unescaped, then escapes the result's dots the same way. detokenizing
// it (see detokenizeEscapedDots) gives the original back. It also
// returns the kept values of the runs it tokenized (see anyKnownNow). An
// error means a value was found that could not be replaced; the caller
// must block the text, as for the same value written with plain dots.
func (e *Engine) tokenizeEscapedDots(text string) (string, []string, error) {
	var kept []string
	var firstErr error
	var spans []tokenSpan
	for _, r := range dotFormRuns(text) {
		spans = append(spans, tokenSpan{from: r[0], start: r[0], end: r[1]})
	}
	out := replaceSpans(text, spans, func(m string) string {
		if firstErr != nil {
			return m
		}
		plain, escapes := splitDots(m)
		out, k, err := e.tokenizeKept(plain)
		if err != nil {
			firstErr = err
			return m
		}
		if out == plain {
			kept = append(kept, k...)
			return m
		}
		escaped, ok := joinDots(out, escapes)
		if real := e.Detokenize(m); !ok || !strings.EqualFold(e.Detokenize(escaped), real) {
			// Something in it was found but would not come back the same
			// this way. Replace the run as one opaque value, which does.
			whole, err := e.applyDetections(m, []Detection{labelledDetection(0, len(m), real, "host")})
			if err != nil {
				firstErr = err
				return m
			}
			return whole
		}
		kept = append(kept, k...)
		return escaped
	})
	if firstErr != nil {
		return "", nil, firstErr
	}
	return out, kept, nil
}

// escapedDotRunCore finds a domain or IPv4 placeholder written with its
// dots escaped, as a model writes it in a regex or sed pattern
// ("tok<hex>\.com", "198\.18\.0\.40"), or escaped twice inside a JSON
// string. The plain passes would restore "tok<hex>" alone and leave the
// echoed "\.com" after the real domain ("acme.com\.com"). As in
// escapedDotsRe, not every dot need be escaped. Bounded, as no
// placeholder's name has more labels.
var escapedDotRunCore = boundaryCore{re: regexp.MustCompile(`(?:` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}|TOK[0-9A-F]{16}|198|240)(?:` + dotForms + `[A-Za-z0-9-]+){1,12}|\d{1,3}(?:` + dotForms + `\d{1,3}){2}` + dotForms + `(?i:in-addr)` + dotForms + `(?i:arpa)`), boundary: true}

// detokenizeEscapedDots restores each escapedDotRunCore run with its dots
// unescaped, then escapes the restored value's dots the same way.
func (e *Engine) detokenizeEscapedDots(text string) string {
	return replaceSpans(text, coreMatches(escapedDotRunCore, text), func(m string) string {
		if !hasDotForm(m) {
			return m
		}
		plain, escapes := splitDots(m)
		restored := e.detokenizeText(plain)
		if restored == plain {
			return m
		}
		if escaped, ok := joinDots(restored, escapes); ok {
			return escaped
		}
		return m
	})
}

// macTokenCore is a MAC placeholder in any of the forms macDetector writes,
// and in either letter case.
var macTokenCore = boundaryCore{re: regexp.MustCompile(`(?i)02(?::00:00:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}|-00-00-[0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2}|00\.00[0-9a-f]{2}\.[0-9a-f]{4})`), boundary: true, end: true}

// shortMACTokenRe is one without leading zeros; see shortMACs.
var shortMACTokenRe = regexp.MustCompile(`2:0:0(?::[0-9a-fA-F]{1,2}){3}`)

// detokenizeMACs restores MAC addresses, written as the placeholder is.
func (e *Engine) detokenizeMACs(text string, dbg *debuglog.Logger) string {
	restore := func(m string) string {
		mac, _ := canonicalMAC(m)
		real, ok := e.store.LookupReal(mac)
		if !ok {
			return m
		}
		real = writeMACLike(real, m)
		dbg.Replacement("detokenize", "mac", real, m)
		return real
	}
	if strings.Contains(text, "02:00:00:") || strings.Contains(text, "02-00-00-") || strings.Contains(text, "0200.00") {
		text = replaceSpans(text, coreMatches(macTokenCore, text), restore)
	}
	if strings.Contains(text, "2:0:0:") {
		var spans []tokenSpan
		for _, loc := range shortMACTokenRe.FindAllStringIndex(text, -1) {
			if standsAsShortMAC(text, loc[0], loc[1]) {
				spans = append(spans, tokenSpan{from: loc[0], start: loc[0], end: loc[1]})
			}
		}
		text = replaceSpans(text, spans, restore)
	}
	return text
}

func (e *Engine) detokenizeText(text string) string {
	dbg := e.debug.Load()
	if hasLDAPName(text) {
		text = e.detokenizeLDAPNames(text, dbg)
	}
	text = e.detokenizeDomainTokens(text, dbg)
	text = e.detokenizeEmailLocalTokens(text, dbg)
	text = e.detokenizeIPv4Wildcards(text, dbg)
	text = e.detokenizeIPv4Forms(text, dbg)
	text = e.detokenizeIPv4Tokens(text, dbg)
	text = e.detokenizeDashedIPv4Tokens(text, dbg)
	text = e.detokenizeKnownForms(text, dbg)
	text = e.detokenizeIPv6Tokens(text, dbg)
	text = e.detokenizeEscapedNumbers(text, dbg)
	text = e.detokenizeIntlPhones(text, dbg)
	text = e.detokenizeIntlPhoneTokens(text, dbg)
	text = e.detokenizeUSPhones(text, dbg)
	text = e.detokenizeCards(text, dbg)
	text = e.detokenizeIBANs(text, dbg)
	text = e.detokenizeSSNs(text, dbg)
	text = e.detokenizeUKPhones(text, dbg)
	text = e.detokenizeAadhaar(text, dbg)
	text = e.detokenizeMACs(text, dbg)
	mask := tokenPatternMask(text) // see detokenize_gate.go
	if mask == 0 {
		return text
	}
	text = replaceSpans(text, tokenMatches(text, mask), func(tok string) string {
		real, n, ok := e.realOf(tok)
		if !ok {
			return tok
		}
		dbg.Replacement("detokenize", "credential", real, tok[:n])
		return real + tok[n:]
	})
	return text
}

// SafeFlushPoint returns the largest N <= len(buf) such that buf[:N] can
// be safely detokenized and emitted right now during streaming, without
// risking cutting a credential that hasn't finished arriving yet. See
// tokenstore.spanTrie's doc comment for the underlying mechanism and why
// it's exact rather than an approximation: every span this could ever
// need to hold back was registered by this same Engine's Tokenize call
// before the request that could produce this response was ever sent, so
// there's nothing here Claude could echo that isn't already a known,
// exact, complete string.
//
// A defanged placeholder ("tok<hex>[.]com") is written with brackets, at
// which text is cut otherwise, so one still arriving is held back here.
func (e *Engine) SafeFlushPoint(buf []byte) int {
	n := e.store.SafeFlushPoint(buf)
	from := max(0, len(buf)-maxDefangedLen)
	if tail := buf[from:]; bytes.IndexByte(tail, '[') >= 0 {
		if loc := defangedTailRe.FindIndex(tail); loc != nil && !zoneTailRe.Match(tail) {
			n = min(n, from+loc[0])
		}
	}
	if tail := buf[max(0, len(buf)-maxSpacedName):]; bytes.Contains(tail, []byte("DC")) {
		if loc := spacedNameTailRe.FindSubmatchIndex(tail); loc != nil {
			n = min(n, len(buf)-len(tail)+loc[2])
		}
	}
	// What is held back may look like the end of a whole placeholder:
	// "02-00-00-1F-26-DC" and then "DC = ...".
	return e.KeepWholeSpans(buf, n)
}

const maxDefangedLen = 200

// spacedNameTailRe is a name as openssl prints it, "DC = com, DC = acmebank",
// at the end of a text, whole or not. Which part stands for the domain shows
// only with all of them, and text is cut at the spaces otherwise.
var spacedNameTailRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(DC(?: (?:=(?: [A-Za-z0-9-]*(?:, ?DC = [A-Za-z0-9-]*)*(?:,(?: (?:D(?:C(?: (?:= ?)?)?)?)?)?)?)?)?)?)$`)

const maxSpacedName = 300

// zoneTailRe is a whole reverse zone with a "[" behind it.
var zoneTailRe = regexp.MustCompile(`(?i)\.in-addr\.arpa\[$`)

// defangedTailRe is a defanged placeholder at the end of a text, whole or
// up to any point after its first bracket.
var defangedTailRe = regexp.MustCompile(`(?:` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}|TOK[0-9A-F]{16}|198|240)(?:(?:\.|\[\.\]|\[dot\])[A-Za-z0-9-]+){0,12}(?:\.|\[(?:\.\]?|d(?:o(?:t\]?)?)?)?)?$`)

// ownFormRes match placeholders in any form a model may write them, not
// only the registered ones: with escaped dots, where an email's local part
// is then on its own, as a wildcard, with dashes, for another host of a
// known network, or a number with other separators.
var ownFormRes = []*regexp.Regexp{
	escapedDotRunCore.re, ipNetworkWildcardCore.re, ipNetworkDashedTokenCore.re, ipv6TokenCandidateRe, macTokenCore.re, shortMACTokenRe, domainTokenCore.re,
	emailLocalTokenCore.re, upperEmailLocalCore.re, upperDomainTokenCore.re, ldapTokenRe, usPlaceholderRe, intlPlaceholderRe, aadhaarPlaceholderRe,
	ipv4FormTokenRe, underscoreTokenRe, reverseZoneTokenRe, cardPlaceholderRe, ibanPlaceholderRe, ukPlaceholderRe,
}

// KeepWholeSpans moves a flush point n back to the start of any
// complete known span in buf that it would cut. A caller that lowers
// SafeFlushPoint's answer (to a word boundary, say) can land inside a
// span SafeFlushPoint itself let through whole: a PEM placeholder
// ("...REDACTED PRIVATE KEY-----") holds spaces, and its closing
// "-----" is also how the next one would begin, so a word-boundary cut
// split it into "...PRIVATE " and "KEY-----", neither restorable.
func (e *Engine) KeepWholeSpans(buf []byte, n int) int {
	if n <= 0 || n >= len(buf) {
		return n
	}
	var spans [][2]int
	for _, sp := range e.store.AlreadyTokenizedSpans(string(buf)) {
		spans = append(spans, [2]int{sp.Start, sp.End})
	}
	for _, re := range ownFormRes {
		for _, loc := range re.FindAllIndex(buf, -1) {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
	}
	for _, n := range e.escapedPlaceholders(string(buf), nil) {
		spans = append(spans, [2]int{n.start, n.end})
	}
	// Again after each move: it can lead into the one before.
	for moved := true; moved; {
		moved = false
		for _, sp := range spans {
			if sp[0] < n && n < sp[1] {
				n, moved = sp[0], true
			}
		}
	}
	return n
}

// isASCIILetter reports whether c is an ASCII letter.
func isASCIILetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// detokenizeEmailLocalTokens restores "user-<hex>" to the real local
// part alone. The stored value behind the token is the full lowercased
// email address (see emailLocalTokenCore for why), so this extracts just
// the piece before "@" rather than substituting the whole thing, which
// would duplicate the domain the domain-token pass already restores next
// to it.
func (e *Engine) detokenizeEmailLocalTokens(text string, dbg *debuglog.Logger) string {
	cands := emailLocalTokenCore.candidates(text, 0, nil)
	if strings.Contains(text, "USER-") {
		cands = upperEmailLocalCore.candidates(text, 1, cands)
	}
	return replaceSpans(text, pickMatches(cands), func(tok string) string {
		real, ok := e.store.LookupReal(strings.ToLower(tok))
		if !ok {
			return tok
		}
		if tok != strings.ToLower(tok) {
			real = strings.ToUpper(real)
		}
		dbg.Replacement("detokenize", "email_local", real, tok)
		if at := strings.LastIndexByte(real, '@'); at != -1 {
			return real[:at]
		}
		return real
	})
}

// detokenizeIPv4Tokens restores "198.18.<net>.<host>" to the real
// "<a>.<b>.<c>.<host>": the network portion is looked up, the host
// octet is carried straight through from the match, unchanged.
func (e *Engine) detokenizeIPv4Tokens(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, tokenstore.TokenIPNetworkPrefix) && !strings.Contains(text, tokenstore.TokenIPNetworkPrefix2) &&
		!strings.Contains(text, tokenstore.TokenIPNetworkOverflowPrefix) {
		return text
	}
	var cands []tokenSpan
	for i, c := range ipNetworkTokenCores {
		cands = c.candidates(text, i, cands)
	}
	return replaceSpans(text, pickMatches(cands), func(m string) string {
		sub := ipNetworkTokenRe.FindStringSubmatch(m)
		netToken := sub[1]
		if realNet, ok := e.store.LookupReal(netToken); ok {
			real := realNet + "." + sub[2]
			dbg.Replacement("detokenize", "ip_network", real, m)
			return real
		}
		return m
	})
}

// ipNetworkWildcardCore is a network placeholder followed by ".*", the
// form ipv4WildcardRe's detections take ("198.18.0.*").
var ipNetworkWildcardCore = boundaryCore{re: regexp.MustCompile(`(?:` +
	regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix) + `|` + regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix2) + `)\d{1,3}\.\*|` +
	regexp.QuoteMeta(tokenstore.TokenIPNetworkOverflowPrefix) + `\d{1,3}\.\d{1,3}\.\*`), boundary: true}

// detokenizeIPv4Wildcards restores a network placeholder written as a
// wildcard range to the real network, keeping the ".*".
func (e *Engine) detokenizeIPv4Wildcards(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, ".*") {
		return text
	}
	return replaceSpans(text, coreMatches(ipNetworkWildcardCore, text), func(m string) string {
		netToken := strings.TrimSuffix(m, ".*")
		if realNet, ok := e.store.LookupReal(netToken); ok {
			dbg.Replacement("detokenize", "ip_network", realNet+".*", m)
			return realNet + ".*"
		}
		return m
	})
}

// ipNetworkTokenCores match what ipNetworkTokenRe matches, one placeholder
// range each, so Go's matcher can jump to the fixed start; see
// boundaryCore. A "_" on either side is a boundary: the placeholder may
// stand in a file name ("nmap_198.18.0.3.xml", "198.18.0.3_scan.txt").
var ipNetworkTokenCores = []boundaryCore{
	{re: regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix) + `\d{1,3}\.\d{1,3}`), boundary: true, end: true},
	{re: regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenIPNetworkPrefix2) + `\d{1,3}\.\d{1,3}`), boundary: true, end: true},
	{re: regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenIPNetworkOverflowPrefix) + `\d{1,3}\.\d{1,3}\.\d{1,3}`), boundary: true, end: true},
}

// ipNetworkDashedTokenRe is ipNetworkTokenRe with dashes for dots: an
// IPv4 placeholder written into a host label ("ip-198-18-0-40.ec2…"; see
// withHostIP).
var ipNetworkDashedTokenRe = regexp.MustCompile(`((?:198-18-|198-19-)\d{1,3}|240-\d{1,3}-\d{1,3})-(\d{1,3})`)

var ipNetworkDashedTokenCore = boundaryCore{re: ipNetworkDashedTokenRe, boundary: true, end: true}

// detokenizeDashedIPv4Tokens restores a dashed IPv4 placeholder to the
// real address, dashed the same way. Text with no "198-1" or "240-" in
// it, nearly all of it, skips the regex.
func (e *Engine) detokenizeDashedIPv4Tokens(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "198-1") && !strings.Contains(text, "240-") {
		return text
	}
	return replaceSpans(text, coreMatches(ipNetworkDashedTokenCore, text), func(m string) string {
		sub := ipNetworkDashedTokenRe.FindStringSubmatch(m)
		if realNet, ok := e.store.LookupReal(strings.ReplaceAll(sub[1], "-", ".")); ok {
			real := strings.ReplaceAll(realNet, ".", "-") + "-" + sub[2]
			dbg.Replacement("detokenize", "ip_network", real, m)
			return real
		}
		return m
	})
}

// detokenizeIPv6Tokens restores a /64 network-token plus its preserved
// interface ID to the real address. It parses the candidate through
// netip FIRST (letting Go's real IPv6 parser correctly expand whatever
// "::" compression the visible text uses) rather than trying to
// pattern-match a specific group count, which breaks the moment
// compression merges a zero group straddling the network/host boundary
// (e.g. "fd00:c0de:0:1::1234" has only 5 visible groups where the
// uncompressed form has 6, so a rigid regex wouldn't match it).
// Once parsed, the network-token's 4 bytes sit at a fixed byte offset
// regardless of how the text was written, so the exact lookup key the
// generator originally minted can be reconstructed byte-for-byte.
func (e *Engine) detokenizeIPv6Tokens(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, tokenstore.TokenIPv6NetworkPrefix) && !strings.Contains(text, strings.ToUpper(tokenstore.TokenIPv6NetworkPrefix)) {
		return text
	}
	return ipv6TokenCandidateRe.ReplaceAllStringFunc(text, func(m string) string {
		// A log's "address: message" colon follows the placeholder; see
		// ipv6Detector. Restore the address and keep the colon.
		if strings.HasSuffix(m, ":") && !strings.HasSuffix(m, "::") {
			return e.detokenizeIPv6Token(m[:len(m)-1], dbg) + ":"
		}
		return e.detokenizeIPv6Token(m, dbg)
	})
}

// detokenizeIPv6Token restores one IPv6 placeholder m, or returns m.
func (e *Engine) detokenizeIPv6Token(m string, dbg *debuglog.Logger) string {
	if _, to := trimIPv6(m); to < len(m) {
		return e.detokenizeIPv6Token(m[:to], dbg) + m[to:] // a port after it
	}
	addr, err := netip.ParseAddr(m)
	if err != nil {
		return m // over-matched a trailing character or similar; not a fully valid address
	}
	b := addr.As16()
	netToken := fmt.Sprintf("%s%02x%02x:%02x%02x", tokenstore.TokenIPv6NetworkPrefix, b[4], b[5], b[6], b[7])
	realNetHex, ok := e.store.LookupReal(netToken)
	if !ok {
		return m
	}
	full := hexToIPv6Groups(realNetHex) + ":" + e.realIPv6Host(b[8:])
	result := full
	if realAddr, err := netip.ParseAddr(full); err == nil {
		result = writeIPv6Like(realAddr, m)
	}
	dbg.Replacement("detokenize", "ipv6_network", result, m)
	return result
}

// detokenizeIntlPhoneTokens restores "+<cc>-555-<nnnn>" to the real E.164
// number. Only the "555-<nnnn>" portion was ever minted/stored as a
// token (the "+<cc>-" prefix is the real country code, echoed literally
// at tokenize time (see intlPhoneDetector's Format), so that's the
// substring looked up, not the whole match.
//
// A "555-01XX" suffix is skipped here rather than looked up: that's
// TokenPhonePrefix's own reserved NANP subrange (see nextPhone/
// nextIntlPhone in tokenstore/generator.go, which keeps intl-phone's
// random draw out of it), so any "+<cc>-555-01XX" match here is a NANP
// phone token that happens to sit right after an unrelated literal
// "+<cc>-" in the source text (routine for a NANP number written with
// an explicit country code; phoneRe's leading boundary doesn't capture
// it, so it passes through as plain text on both sides), not a genuine
// international token. Leaving it for the plain tokenPatterns pass right
// below restores just the "555-01XX" portion via its own dedicated
// regex, keeping the literal prefix intact instead of swallowing it.
func (e *Engine) detokenizeIntlPhoneTokens(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, tokenstore.TokenIntlPhonePrefix) {
		return text
	}
	return intlPhoneTokenRe.ReplaceAllStringFunc(text, func(m string) string {
		i := strings.Index(m, tokenstore.TokenIntlPhonePrefix)
		if i == -1 {
			return m
		}
		key := m[i:]
		if strings.HasPrefix(key, tokenstore.TokenPhonePrefix) {
			return m
		}
		if real, ok := e.store.LookupReal(key); ok {
			dbg.Replacement("detokenize", "intl_phone", real, key)
			return real
		}
		return m
	})
}

// hexToIPv6Groups renders a 16-character hex string (the stored /64
// network key) as four colon-separated 4-hex-digit groups.
func hexToIPv6Groups(h string) string {
	groups := make([]string, 0, 4)
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:min(i+4, len(h))])
	}
	return strings.Join(groups, ":")
}

// detokenizeDomainTokens finds every org-token and restores it to the
// real registrable domain. Reconstructing subdomain labels and suffix
// is unnecessary because they were never modified in the first place
// (they sit outside the matched span, both at tokenize time and here).
// What DOES need care is the trailing echoed suffix that WAS added at
// tokenize time (e.g. "tok1a2b3c4d5e6f70.co.uk", where the ".co.uk" is a
// literal echo of the real suffix, written so the text reads naturally).
// That echo must be consumed as part of the match and replaced together
// with the token, or it would be left dangling next to the restored real
// domain. The number of labels to consume isn't visible in the token
// text; it depends on the real suffix, which is why this can't be a
// single self-contained regex like the other token patterns and instead
// looks the real value up first, then checks how much of the text
// immediately following the token matches that value's own suffix.
func (e *Engine) detokenizeDomainTokens(text string, dbg *debuglog.Logger) string {
	cands := domainTokenCore.candidates(text, 0, nil)
	if strings.Contains(text, "TOK") {
		cands = upperDomainTokenCore.candidates(text, 1, cands)
	}
	matches := pickMatches(cands)
	if matches == nil {
		return text
	}

	var sb strings.Builder
	last := 0
	for _, m := range matches {
		// m[2],m[3] is capture group 1 -- the token itself, excluding
		// whatever boundary character group 0 (the whole match) may have
		// consumed ahead of it. See domainTokenCore's doc comment.
		start, tokEnd := m.start, m.end
		if start < last {
			continue // overlapped a previous (extended) match; skip
		}
		tok := text[start:tokEnd]
		end := tokEnd
		replacement := tok // fail open: unrecognized token stays literal

		if real, ok := e.store.LookupReal(strings.ToLower(tok)); ok {
			// Written in capitals, as for a Kerberos realm, it is restored
			// in capitals.
			if tok != strings.ToLower(tok) {
				real = strings.ToUpper(real)
			}
			replacement = real
			real = strings.ToLower(real)
			suffix := ""
			if parts, ok := splitTenantSubdomainSaaS(real); ok {
				suffix = parts.suffix
			} else if parts, ok := splitDomain(real); ok {
				// splitDomain, not a bare publicsuffix.PublicSuffix(real)
				// call: real is already the final, tokenize-time-resolved
				// registrable domain, which for a doubled-suffix input
				// (e.g. the original FQDN was "svc-b.widgetcorp.net.net")
				// is itself "widgetcorp.net.net" -- a string publicsuffix
				// alone parses as suffix "net" (it has no notion that the
				// two "net"s are a duplication, only splitDomain's own
				// walk-back loop does). Using that shorter suffix here
				// would only consume ONE of the two echoed ".net"
				// segments actually sitting in the wire text, leaving the
				// second dangling as literal text next to the restored
				// real value. splitDomain's walk-back is idempotent on an
				// already-registrable domain -- splitDomain("widgetcorp.net.net")
				// independently re-derives suffix "net.net", matching
				// tokenize time exactly -- so calling it again here on
				// real recovers the same suffix that was actually echoed
				// onto the wire, without needing to have stored it
				// separately.
				suffix = parts.suffix
			} else if _, rest, ok := strings.Cut(real, "."); ok {
				// A block-listed name on a suffix the public list does
				// not know ("acmecorp.test"): the block rules split it
				// at its first dot (NewDomainBackstop), so the placeholder
				// carries everything after that dot.
				suffix = rest
			}
			if suffix != "" {
				echoed := "." + suffix
				// Only a whole suffix: "tok….company" must not lose
				// ".com" and come back as "acmecorp.company". Only a
				// letter continues it, since a suffix never goes on
				// with a digit: "tok….com-subs.txt" and "tok….com1" are
				// the suffix followed by something else.
				if after := text[end:]; len(after) >= len(echoed) && strings.EqualFold(after[:len(echoed)], echoed) &&
					(len(after) == len(echoed) || !isASCIILetter(after[len(echoed)]) || startsWithScheme(after[len(echoed):])) {
					// The ending as the model wrote it: "tok<hex>.COM".
					replacement = replacement[:len(replacement)-len(echoed)] + after[:len(echoed)]
					end += len(echoed)
				}
			}
			// Logged with the FULL wire-visible span (token + echoed
			// suffix, e.g. "tok6a44f00e1999f85d.co"), not the bare
			// stored key alone; that's what actually appeared on the
			// wire and is what you'd grep a Full-tier body dump for.
			dbg.Replacement("detokenize", "domain", real, text[start:end])
		}

		sb.WriteString(text[last:start])
		sb.WriteString(replacement)
		last = end
	}
	sb.WriteString(text[last:])
	return sb.String()
}
