package redact

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// TestDomainDetect_UnderscoreGluedPrefix is a regression test for a real
// leak found live: a domain glued directly onto a preceding identifier
// via underscore -- e.g. a locally-created filename like
// "hdr_widgetcorp-fixture.com" (a genuinely common pattern: dumping a
// captured response to a file named after its target) -- was invisible
// to domainLabelUnicodeRe entirely. RE2's \b treats "_" as a word character, so no
// boundary ever fired between "_" and the domain's first letter, and the
// WHOLE domain (not just a fragment) escaped detection. Confirmed before
// the fix: domainDetector{}.Detect("hdr_widgetcorp-fixture.com") returned
// zero detections.
func TestDomainDetect_UnderscoreGluedPrefix(t *testing.T) {
	dets, err := domainDetector{}.Detect("cat /tmp/hdr_widgetcorp-fixture.com | head -1")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 {
		t.Fatalf("expected 1 detection, got %d: %+v", len(dets), dets)
	}
	d := dets[0]
	if got := "cat /tmp/hdr_widgetcorp-fixture.com | head -1"[d.Start:d.End]; got != "widgetcorp-fixture.com" {
		t.Errorf("detected span = %q, want %q", got, "widgetcorp-fixture.com")
	}
}

// TestDomainDetect_BareFilenameExemptionStillWorks pins that a bare
// (no-subdomain, no-scheme) mention in a filename-collision TLD is still
// correctly exempted after the regex rework -- e.g. "crt.sh" with no
// surrounding evidence is still a plausible shell-script filename
// mention, not a domain, exactly as before the fix.
func TestDomainDetect_BareFilenameExemptionStillWorks(t *testing.T) {
	dets, err := domainDetector{}.Detect("run get-crt.sh now")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 0 {
		t.Fatalf("expected 0 detections (bare filename-collision exemption), got %d: %+v", len(dets), dets)
	}
}

// TestEngine_BlockListSafetyPass_CatchesOrgNameInPreservedSubdomainLabel
// is a regression test for a real leak found live: a customer's own name
// (an explicit block rule) survives when it appears as a NON-adjacent
// subdomain label in a multi-level hostname -- e.g. an Akamai CNAME
// target shaped like "www.<customer>.<edge-hash>.edgekey.net". The domain
// detector only ever redacts the single label immediately before the
// recognized public suffix (the edge-hash here), and preserves every
// other label -- including the customer's real name -- as "safe"
// subdomain-prefix text. Because the domain detection's span covers the
// WHOLE hostname, it wins overlap resolution against the block
// detector's own independent match on the same substring, silently
// suppressing it. Fixed with an unconditional final safety pass (see
// Engine.blockListSafetyPass) that re-scans the block patterns against
// the already-substituted output -- a no-op for every correctly-handled
// occurrence, since those no longer contain the literal string, but a
// real backstop for exactly this case.
func TestEngine_BlockListSafetyPass_CatchesOrgNameInPreservedSubdomainLabel(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{
		regexp.MustCompile(`(?i)widgetcorp`),
	})))

	in := "www.widgetcorp.abcdef1234567890.edgekey.net"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(out), "widgetcorp") {
		t.Fatalf("LEAK: org name survived as a preserved subdomain label: %q", out)
	}
	back := e.Detokenize(out)
	if back != in {
		t.Fatalf("round-trip mismatch:\n  in:   %q\n  out:  %q\n  back: %q", in, out, back)
	}
}

// TestSplitDomain_DoubledTLDSuffix is a regression test for a real leak
// found in a production engagement: golang.org/x/net/publicsuffix's
// EffectiveTLDPlusOne only ever looks one label to the left of the
// recognized public suffix. When that suffix appears twice in a row
// (e.g. an LLM restating a domain in its own write-up and accidentally
// duplicating the TLD), the "one label left" it finds is the suffix's
// own second occurrence, not the real organization label another step
// further left, which never gets classified as orgLabel at all.
func TestSplitDomain_DoubledTLDSuffix(t *testing.T) {
	parts, ok := splitDomain("svc-b.widgetcorp.net.net")
	if !ok {
		t.Fatal("expected splitDomain to succeed")
	}
	if parts.orgLabel != "widgetcorp" {
		t.Errorf("orgLabel = %q, want %q", parts.orgLabel, "widgetcorp")
	}
	if parts.suffix != "net.net" {
		t.Errorf("suffix = %q, want %q", parts.suffix, "net.net")
	}
	if parts.subdomainPrefix != "svc-b." {
		t.Errorf("subdomainPrefix = %q, want %q", parts.subdomainPrefix, "svc-b.")
	}
	if parts.registrable != "widgetcorp.net.net" {
		t.Errorf("registrable = %q, want %q", parts.registrable, "widgetcorp.net.net")
	}
}

// TestSplitDomain_DoubledTLDSuffix_NoSubdomain covers the bare
// registrable-domain case (no subdomain prefix at all) with the same
// doubled-suffix shape.
func TestSplitDomain_DoubledTLDSuffix_NoSubdomain(t *testing.T) {
	parts, ok := splitDomain("widgetcorp.net.net")
	if !ok {
		t.Fatal("expected splitDomain to succeed")
	}
	if parts.orgLabel != "widgetcorp" {
		t.Errorf("orgLabel = %q, want %q", parts.orgLabel, "widgetcorp")
	}
	if parts.subdomainPrefix != "" {
		t.Errorf("subdomainPrefix = %q, want empty", parts.subdomainPrefix)
	}
}

// TestSplitDomain_NormalDomainsUnaffected pins that the doubled-suffix
// correction never triggers for ordinary domains, including ones whose
// organization label happens to itself look TLD-shaped as long as it
// doesn't literally repeat the suffix immediately next to it.
func TestSplitDomain_NormalDomainsUnaffected(t *testing.T) {
	cases := []struct {
		fqdn            string
		wantOrgLabel    string
		wantSuffix      string
		wantSubdomain   string
		wantRegistrable string
	}{
		{"widgetcorp-fixture.com", "widgetcorp-fixture", "com", "", "widgetcorp-fixture.com"},
		{"portal.widgetcorp-fixture.com", "widgetcorp-fixture", "com", "portal.", "widgetcorp-fixture.com"},
		{"xyzexample.co.uk", "xyzexample", "co.uk", "", "xyzexample.co.uk"},
		{"art.com", "art", "com", "", "art.com"}, // org label happens to be a real gTLD word, but doesn't repeat "com"
		{"sub.art.com", "art", "com", "sub.", "art.com"},
	}
	for _, c := range cases {
		t.Run(c.fqdn, func(t *testing.T) {
			parts, ok := splitDomain(c.fqdn)
			if !ok {
				t.Fatalf("expected splitDomain(%q) to succeed", c.fqdn)
			}
			if parts.orgLabel != c.wantOrgLabel {
				t.Errorf("orgLabel = %q, want %q", parts.orgLabel, c.wantOrgLabel)
			}
			if parts.suffix != c.wantSuffix {
				t.Errorf("suffix = %q, want %q", parts.suffix, c.wantSuffix)
			}
			if parts.subdomainPrefix != c.wantSubdomain {
				t.Errorf("subdomainPrefix = %q, want %q", parts.subdomainPrefix, c.wantSubdomain)
			}
			if parts.registrable != c.wantRegistrable {
				t.Errorf("registrable = %q, want %q", parts.registrable, c.wantRegistrable)
			}
		})
	}
}

// TestSplitDomain_GenuineRepeatedWordDomainWithNoSubdomain documents the
// accepted, narrow tradeoff of the doubled-suffix fix: a domain whose
// REAL registrable name is itself a repeated word matching its own TLD
// (a rare "domain hack" style registration, e.g. "io.io") still splits
// correctly as long as there's no subdomain in front of it; the
// doubled-suffix walk-left loop only ever triggers when there's
// something further left to walk into.
func TestSplitDomain_GenuineRepeatedWordDomainWithNoSubdomain(t *testing.T) {
	parts, ok := splitDomain("io.io")
	if !ok {
		t.Fatal("expected splitDomain to succeed")
	}
	if parts.orgLabel != "io" || parts.suffix != "io" {
		t.Errorf("orgLabel/suffix = %q/%q, want io/io", parts.orgLabel, parts.suffix)
	}
}

// TestDetokenize_DomainTokenGluedToPrecedingUnderscore is a regression
// test for a real bug found live, the detokenize-direction mirror of
// TestDomainDetect_UnderscoreGluedPrefix above: a model echoing a
// previously-tokenized value verbatim (exactly what it's supposed to do)
// wrote it as part of a locally-created filename like
// "hdr_tok<hex>.com" -- domainTokenRe's old bare \b never fires between
// "_" and the token's first character, so detokenization silently
// skipped it and the raw token, not the real value, reached the
// operator's own terminal. Fixed the same way as the tokenize-direction
// bug: the boundary moved into a capture group so "_" (like any other
// non-alphanumeric character) now correctly separates the token from
// what precedes it.
func TestDetokenize_DomainTokenGluedToPrecedingUnderscore(t *testing.T) {
	e, _ := newCorpusEngine(t)

	tokenized, err := e.Tokenize("saved as /tmp/hdr_widgetcorp-fixture.com for later diffing")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tokenized, "widgetcorp-fixture.com") {
		t.Fatalf("expected the domain to be tokenized on the way out, got %q", tokenized)
	}

	back := e.Detokenize(tokenized)
	if back != "saved as /tmp/hdr_widgetcorp-fixture.com for later diffing" {
		t.Fatalf("expected the underscore-glued token to detokenize back to the real value, got %q", back)
	}
}

// TestDomainDetect_ForceAsDomainBypassesBareFilenameExemption is the
// mirror of TestDomainDetect_BareFilenameExemptionStillWorks: the same
// bare, no-subdomain mention in a filename-collision TLD that's normally
// exempted must be treated as a real domain when it's in forceAsDomain
// (populated from an operator's own rules.json block entry for exactly
// this bare registrable domain; see rules.Compiled.ForcedDomains).
func TestDomainDetect_ForceAsDomainBypassesBareFilenameExemption(t *testing.T) {
	d := domainDetector{forceAsDomain: map[string]bool{"widgetcorp-fixture.do": true}}
	dets, err := d.Detect("checked widgetcorp-fixture.do, found the admin panel")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 {
		t.Fatalf("expected 1 detection once widgetcorp-fixture.do is force-listed, got %d: %+v", len(dets), dets)
	}
	if got := "checked widgetcorp-fixture.do, found the admin panel"[dets[0].Start:dets[0].End]; got != "widgetcorp-fixture.do" {
		t.Errorf("detected span = %q, want %q", got, "widgetcorp-fixture.do")
	}

	// An unrelated domain under the same collision-prone TLD, NOT in the
	// force list, must still be exempted exactly as before -- the force
	// list is per-domain, not a blanket toggle for the whole TLD.
	dets2, err := d.Detect("run get-crt.sh now")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets2) != 0 {
		t.Fatalf("expected 0 detections for a domain NOT in the force list, got %d: %+v", len(dets2), dets2)
	}
}

// TestDomainDetect_ForceAsDomainInternalOnlyTLD is the fallback path for
// a domain whose TLD isn't a recognized public suffix at all -- an
// Active Directory forest name, a purely-internal naming scheme
// (something like "printer.mycorpad", not on any public suffix list and
// not one of tlds.go's curated "local"/"internal" exceptions either).
// domainReplacement never validates these on its own; forcedDomainSuffix
// is the fallback that trusts the operator's own IsDomain assertion
// instead. Must still work with a subdomain (preserved as literal
// prefix) and reject an unrelated domain not in the force list.
func TestDomainDetect_ForceAsDomainInternalOnlyTLD(t *testing.T) {
	if _, _, ok := DomainRegistrablePart("fileserver.mycorpad"); ok {
		t.Fatal("test premise broken: \"mycorpad\" is apparently already a recognized suffix")
	}

	d := domainDetector{forceAsDomain: map[string]bool{"fileserver.mycorpad": true}}

	dets, err := d.Detect("connect to fileserver.mycorpad now")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 {
		t.Fatalf("expected 1 detection for the bare internal domain, got %d: %+v", len(dets), dets)
	}
	if got := "connect to fileserver.mycorpad now"[dets[0].Start:dets[0].End]; got != "fileserver.mycorpad" {
		t.Errorf("detected span = %q, want %q", got, "fileserver.mycorpad")
	}

	in := "printer1.fileserver.mycorpad is offline"
	dets2, err := d.Detect(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets2) != 1 {
		t.Fatalf("expected 1 detection with the subdomain preserved, got %d: %+v", len(dets2), dets2)
	}
	if got := in[dets2[0].Start:dets2[0].End]; got != "printer1.fileserver.mycorpad" {
		t.Errorf("detected span = %q, want %q", got, "printer1.fileserver.mycorpad")
	}
	if dets2[0].Lookups[0].Real != "fileserver.mycorpad" {
		t.Errorf("expected the lookup key to be the registrable part only, got %q", dets2[0].Lookups[0].Real)
	}

	dets3, err := d.Detect("connect to otherhost.notmycorpad now")
	if err != nil {
		t.Fatal(err)
	}
	if len(dets3) != 0 {
		t.Fatalf("expected 0 detections for a domain NOT in the force list, got %d: %+v", len(dets3), dets3)
	}
}

// TestLooksLikeHostname pins the syntactic-only check: an internal-only
// TLD passes (it's still a real hostname shape), but a URL, an email,
// and an arbitrary string all correctly fail -- same grammar domainLabelUnicodeRe
// itself requires, so nothing LooksLikeHostname accepts could ever be
// permanently unmatchable by the real scanning path.
func TestLooksLikeHostname(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"fileserver.mycorpad", true},
		{"widgetcorp-fixture.do", true},
		{"https://widgetcorp-fixture.do", false},
		{"admin@widgetcorp-fixture.do", false},
		{"XyzExampleCorp", false},
		{"widgetcorp-fixture.do/path", false},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			if got := LooksLikeHostname(tc.value); got != tc.want {
				t.Errorf("LooksLikeHostname(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// TestDomainRegistrablePart pins the exact bare-vs-subdomain distinction
// the CLI's block-add warning and rules.Compiled.ForcedDomains both rely
// on: only the bare registrable domain qualifies, not "www." or a real
// subdomain, and a non-domain string or an RFC-reserved example domain
// is correctly rejected outright.
func TestDomainRegistrablePart(t *testing.T) {
	cases := []struct {
		name            string
		value           string
		wantRegistrable string
		wantBare        bool
		wantOK          bool
	}{
		{"bare domain", "widgetcorp-fixture.do", "widgetcorp-fixture.do", true, true},
		{"bare domain, mixed case", "Widgetcorp-Fixture.DO", "widgetcorp-fixture.do", true, true},
		{"subdomain", "admin.widgetcorp-fixture.do", "widgetcorp-fixture.do", false, true},
		{"www prefix", "www.widgetcorp-fixture.do", "widgetcorp-fixture.do", false, true},
		{"not a domain at all", "XyzExampleCorp", "", false, false},
		{"RFC 2606 reserved example domain", "example.com", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			registrable, isBare, ok := DomainRegistrablePart(tc.value)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if registrable != tc.wantRegistrable {
				t.Errorf("registrable = %q, want %q", registrable, tc.wantRegistrable)
			}
			if isBare != tc.wantBare {
				t.Errorf("isBare = %v, want %v", isBare, tc.wantBare)
			}
		})
	}
}

// TestForcedDomain_ConsistentAcrossSubdomainEmailURL is a regression test
// for a real corruption bug found live: before ForcedDomains existed, a
// block-listed bare domain and a LATER subdomain/email/URL occurrence of
// the same domain in the same text collided in the token store (keyed by
// real value alone, not by entity type) -- the domain detector's
// structure-preserving template wrapped the block detector's already-
// opaque token with its own literal suffix, producing garbage like
// "admin.tok-blocked-....do" that didn't even round-trip correctly.
// With the domain detector force-unlocked for this exact registrable
// domain instead, it owns every occurrence consistently and correctly.
func TestForcedDomain_ConsistentAcrossSubdomainEmailURL(t *testing.T) {
	forceAsDomain := map[string]bool{"widgetcorp-fixture.do": true}
	cases := []string{
		"Their storefront is widgetcorp-fixture.do. Their admin panel is at admin.widgetcorp-fixture.do.",
		"Their storefront is widgetcorp-fixture.do. Contact admin@widgetcorp-fixture.do for support.",
		"Their storefront is widgetcorp-fixture.do. See https://admin.widgetcorp-fixture.do/login for the portal.",
	}
	for _, text := range cases {
		t.Run(text, func(t *testing.T) {
			store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
			if err != nil {
				t.Fatalf("tokenstore.Open: %v", err)
			}
			defer store.Close()
			dets := FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(forceAsDomain), nil)
			e := New(store, dets...)

			out, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "widgetcorp-fixture.do") {
				t.Errorf("real domain leaked: %q", out)
			}
			if back := e.Detokenize(out); back != text {
				t.Fatalf("round-trip mismatch:\n  in:   %q\n  out:  %q\n  back: %q", text, out, back)
			}
		})
	}
}

// TestEngine_DomainBackstop_CatchesForcedDomainInsideOtherHosts: a
// --domain entry never reached the block-list safety pass, so CDN, MX and
// S3 names carrying the client's domain as labels went out as they were.
func TestEngine_DomainBackstop_CatchesForcedDomainInsideOtherHosts(t *testing.T) {
	e, _ := newCorpusEngine(t)
	forced := map[string]bool{"acmecorp.com": true}
	e.SetDetectors(append(FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(forced), nil), NewDomainBackstop(forced)))

	for _, in := range []string{
		"www.acmecorp.com.edgekey.net",
		"acmecorp-com.mail.protection.outlook.com",
		"x.acmecorp.com.attacker.net",
		"acmecorp.com.cdn.cloudflare.net",
		"acmecorp.com.s3.amazonaws.com",
		"see portal.acmecorp.com and www.acmecorp.com.edgekey.net",
		"nmap -oA scans/acmecorp.com_full",
		"reports/https_acmecorp.com_443/index.html",
		"subfinder -o acmecorp.com-subs.txt",
		"recon-acmecorp.com-2026-12-12.md",
		"vi acmecorp.com.notes.md",
		"WWW.ACMECORP.COM.EDGEKEY.NET",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(out), "acmecorp") {
			t.Errorf("LEAK: %q -> %q", in, out)
			continue
		}
		// Domains come back in lower case (a known limit); everything
		// else must be byte-identical.
		if back := e.Detokenize(out); !strings.EqualFold(back, in) {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
	}
	// An ordinary mention keeps its normal structure-preserving shape.
	out, _ := e.Tokenize("portal.acmecorp.com")
	if !strings.HasPrefix(out, "portal.tok") || !strings.HasSuffix(out, ".com") {
		t.Errorf("ordinary host changed shape: %q", out)
	}
}

// TestEngine_DetokenizeSuffixBeforeDash: the label-boundary check on the
// echoed suffix counted "-" as continuing it, so "tok….com-subs.txt" came
// back as "acmecorp.com.com-subs.txt". A digit glued on is the same case.
func TestEngine_DetokenizeSuffixBeforeDash(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, in := range []string{"acmecorp-fixture.com-subs.txt", "https---www.acmecorp-fixture.com-443.jpeg", "acmecorp-fixture.com_x", "acmecorp-fixture.com1", "acmecorp-fixture.com10.42.17.23"} {
		out, err := e.Tokenize("host portal.acmecorp-fixture.com")
		if err != nil {
			t.Fatal(err)
		}
		tok := strings.TrimSuffix(strings.TrimPrefix(out, "host portal."), ".com")
		echoed := strings.Replace(in, "acmecorp-fixture", tok, 1)
		if got := e.Detokenize(echoed); got != in {
			t.Errorf("Detokenize(%q) = %q, want %q", echoed, got, in)
		}
	}
}

// TestEngine_BackstopHitIsCached: the cache stored the backstop-rewritten
// text as the key, so a text with a CDN name in it was rescanned on every
// turn.
func TestEngine_BackstopHitIsCached(t *testing.T) {
	e, _ := newCorpusEngine(t)
	forced := map[string]bool{"acmecorp.com": true}
	e.SetDetectors(append(FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(forced), nil), NewDomainBackstop(forced)))
	in := "cname www.acmecorp.com.edgekey.net"
	first, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := e.cache.get(in, e.gen.Load()+e.store.DeleteCount()); !ok {
		t.Fatalf("result for %q was not cached under the original text", in)
	}
	if again, _ := e.Tokenize(in); again != first {
		t.Fatalf("second Tokenize differs: %q vs %q", again, first)
	}
}

// Found by review: a block-listed name on a suffix the public list does
// not know ("acmecorp.test") came back with its suffix doubled when
// more of a name followed ("web01.acmecorp.test.test.bak").
func TestEngine_DomainBackstop_UnlistedSuffixRestoredOnce(t *testing.T) {
	e, _ := newCorpusEngine(t)
	forced := map[string]bool{"acmecorp.test": true}
	e.SetDetectors(append(FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(forced), nil), NewDomainBackstop(forced)))
	for _, in := range []string{"see web01.acmecorp.test.bak and x", "acmecorp.test_x", "dash-x acmecorp.test-y", "web01.acmecorp.test and more"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "acmecorp") {
			t.Errorf("leaked: %q -> %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
	}
}

// TestEngine_BlockedNameInSubdomainLabelRedactedAndRestored: a blocked
// name as the leftmost label of another company's domain (a tenant on a
// SaaS host, a client host under a vendor) used to go out in clear,
// because the safety pass dropped its hit for overlapping the domain's
// registered span, which also covers the labels the domain keeps.
func TestEngine_BlockedNameInSubdomainLabelRedactedAndRestored(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{
		regexp.MustCompile(`(?i)zorblax`),
		regexp.MustCompile(`(?i)secretproj-hq2`),
		regexp.MustCompile(`(?i)dc01`),
	})))
	for _, in := range []string{
		"dc01.acme-fixture.org and DC01.zorblax-fixture.local",
		"see zorblax.somevendor-fixture.com now",
		"tenant zorblax.sharepoint.com and Zorblax.onmicrosoft.com",
		"host secretproj-hq2.widget-fixture.com is up",
		"zorblax.somevendor-fixture.com again, and zorblax alone",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		// Not in the placeholders' own hex, which may hold "dc01".
		if l := regexp.MustCompile(`[0-9a-f]{16,}`).ReplaceAllString(strings.ToLower(out), ""); strings.Contains(l, "zorblax") || strings.Contains(l, "secretproj") || strings.Contains(l, "dc01") {
			t.Errorf("LEAK: blocked name survived in a subdomain label: %q", out)
		}
		if back := e.Detokenize(out); !strings.EqualFold(back, in) {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", in, out, back)
		}
	}
}

// TestEngine_SubdomainKeptBeforeBlockToken: a domain blocked as plain
// text and first seen alone gets a block token; a later "mail.<domain>"
// used to collapse to that token, restoring as the bare domain.
func TestEngine_SubdomainKeptBeforeBlockToken(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{
		regexp.MustCompile(`(?i)acmecorp-fixture\.com`),
	})))
	for _, in := range []string{
		"files in /files/acmecorp-fixture.com/x",
		"open https://mail.acmecorp-fixture.com/owa now",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "acmecorp") {
			t.Errorf("LEAK: %q", out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", in, out, back)
		}
	}
}

// TestEngine_EncodedAtEmailLocalRedacted: an address with its "@"
// URL- or HTML-encoded is not seen as an address; the name before it
// must still be replaced, with the same token as the plain address.
func TestEngine_EncodedAtEmailLocalRedacted(t *testing.T) {
	e, _ := newCorpusEngine(t)
	plain, err := e.Tokenize("mail jdoe@acmecorp-fixture.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"https://x/login?u=jdoe%40acmecorp-fixture.com&a=1",
		"https://x/?u=jdoe%2540acmecorp-fixture.com",
		"<a>jdoe&#64;acmecorp-fixture.com</a>",
		"https%3A%2F%2Facmecorp-fixture.com%2Fx",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "jdoe") || strings.Contains(out, "acmecorp") {
			t.Errorf("LEAK: %q -> %q", in, out)
		}
		if strings.Contains(in, "jdoe") && !strings.Contains(out, plain[len("mail "):strings.IndexByte(plain, '@')]) {
			t.Errorf("%q -> %q: name token differs from the plain address's %q", in, out, plain)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", in, out, back)
		}
	}
	for _, in := range []string{"a 50%40 discount", "v1%40tok"} {
		if out, _ := e.Tokenize(in); out != in {
			t.Errorf("%q changed to %q", in, out)
		}
	}
}

// TestDetokenize_EscapedDotsInRegex: a model writing a placeholder into
// a regex or sed pattern escapes its dots; the restore must give the
// real value escaped the same way, not "acme.com\.com".
func TestDetokenize_EscapedDotsInRegex(t *testing.T) {
	e, _ := newCorpusEngine(t)
	out, err := e.Tokenize("host api.acmecorp-fixture.com at 10.20.30.40")
	if err != nil {
		t.Fatal(err)
	}
	for _, esc := range []string{`\`, `\\`} {
		model := "grep -E '" + strings.ReplaceAll(out, ".", esc+".") + "$' hosts"
		want := "grep -E '" + strings.ReplaceAll("host api.acmecorp-fixture.com at 10.20.30.40", ".", esc+".") + "$' hosts"
		if got := e.Detokenize(model); got != want {
			t.Errorf("escape %q:\n  model: %q\n  got:   %q\n  want:  %q", esc, model, got, want)
		}
	}
	for _, s := range []string{`a\.b 1\.2 tok\.com 198\.51\.100\.1`, `re.compile(r"\d+\.\d+")`} {
		if got := e.Detokenize(s); got != s {
			t.Errorf("ordinary text changed: %q -> %q", s, got)
		}
	}
}

// TestEngine_BlockWordInPublicSuffixLeftAlone: a block word that is also
// part of a public suffix ("bank" in ".bank.in") must not be replaced
// inside the suffix a domain token keeps, or the domain cannot be restored.
func TestEngine_BlockWordInPublicSuffixLeftAlone(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)bank`)})))
	for _, in := range []string{"visit federal-fixture.bank.in today", "mail dmarc@federal-fixture.bank.in", "the bank is big"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "federal") {
			t.Errorf("LEAK: %q", out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", in, out, back)
		}
	}
}

// TestEngine_BlockWordInOwnOutputKeepsRoundTrip: a block word that also
// appears in the text this tool keeps beside a token (a public suffix, an
// address's host number, a host's "ip-"/"ec2" labels) or in the token
// itself ("tok") must never be rewritten there, whatever the value, or the
// value cannot be restored. A block word in a kept subdomain label in
// front of the token is real text and must still be replaced.
func TestEngine_BlockWordInOwnOutputKeepsRoundTrip(t *testing.T) {
	values := []string{
		"portal.federal-fixture.bank.in", "a.b.fixture.co.uk", "dmarc@fixture.gov.in",
		"10.20.30.77", "grafana.10.20.30.40.nip.io", "ip-10-20-30-40.ec2.internal",
		"ec2-10-20-30-40.compute-1.amazonaws.com", "fe80::1ff:fe23:4567:890a",
		"aa:bb:cc:dd:ee:77", "zorblax.sharepoint.com",
	}
	words := []string{"bank", "co", "uk", "gov", "in", "77", "nip", "io", "ec2",
		"internal", "amazonaws", "compute", "tok", "com", "fe80", "ee", "sharepoint"}
	for _, w := range words {
		e, _ := newCorpusEngine(t)
		e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)` + regexp.QuoteMeta(w))})))
		for _, v := range values {
			in := "see " + v + " now"
			out, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("block %q: round trip:\n  in:   %q\n  out:  %q\n  back: %q", w, in, out, back)
			}
		}
	}
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)zorblax`)})))
	in := "see zorblax.sharepoint.com now"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(out), "zorblax") {
		t.Errorf("LEAK: %q", out)
	}
	if back := e.Detokenize(out); back != in {
		t.Errorf("round trip: %q -> %q -> %q", in, out, back)
	}
}

// TestEngine_BlockWordInsideWordRestores: a block rule matches inside a
// word, so its token can follow letters ("mytok-blocked-<hex>"); it must
// still be restored there.
func TestEngine_BlockWordInsideWordRestores(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)acme`)})))
	for _, in := range []string{"myacme corp", "see myacmecorp now", "x_acme_y", "AcmeAcme"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(out), "acme") {
			t.Errorf("LEAK: %q", out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
	}
}

// TestEngine_EmailHostRoundTripAndBlock: an email's host gets what a bare
// host gets. A blocked name in a label kept after the "@" is replaced, an
// address written in the host is replaced, a host whose labels repeat the
// org's name comes back whole, and every case round-trips exactly.
func TestEngine_EmailHostRoundTripAndBlock(t *testing.T) {
	cases := []struct{ block, in, gone string }{
		{"acme", "mail jane@acme.corp-fixture.com now", "acme"},
		{"widgetcorp", "mail jane@widgetcorp.fixture.co.uk now", "widgetcorp"},
		{"", "ssh ubuntu@ip-10-20-30-42.ec2.internal now", "10-20-30"},
		{"", "ssh ubuntu@grafana.10.20.30.42.nip.io now", "10.20.30"},
		{"", "host widgetcorp.widgetcorp-fixture.com now", "widgetcorp"},
		{"", "host vpn.acme.acme-corp.com now", "acme"},
		{"", "mail jane@target-admin.target-corp.com now", "target"},
		{"", "host target-admin.target-corp.com and target-corp.com", "target"},
	}
	for _, c := range cases {
		e, _ := newCorpusEngine(t)
		if c.block != "" {
			e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)` + c.block)})))
		}
		out, err := e.Tokenize(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(out), c.gone) {
			t.Errorf("LEAK %q: %q", c.gone, out)
		}
		if back := e.Detokenize(out); back != c.in {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", c.in, out, back)
		}
	}
}
