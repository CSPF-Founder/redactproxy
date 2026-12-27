package redact

import (
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every token pattern has a fixed piece long enough to rule most text
// out, and the case-insensitive one is checked without case.
func TestTokenPatternLiterals(t *testing.T) {
	for i, lit := range tokenPatternLiterals {
		if len(lit.text) < 4 {
			t.Errorf("pattern %s: fixed text %q is too short to gate on", tokenPatterns[i], lit.text)
		}
	}
	rzp := tokenLiteral{text: "rzp_live_FAKE", fold: true}
	for _, s := range []string{"x RZP_LIVE_FAKE0123", "rzp_live_fake", "aaa Rzp_Live_Fake"} {
		if !containsLiteral(s, rzp) {
			t.Errorf("case-insensitive literal not found in %q", s)
		}
	}
	for _, s := range []string{"", "rzp", "rzp_live_FAK", "r z p_live_FAKE"} {
		if containsLiteral(s, rzp) {
			t.Errorf("case-insensitive literal wrongly found in %q", s)
		}
	}
}

// Text with no placeholder runs no pattern; text with one runs only its
// own, and a placeholder of another kind next to it is still restored.
func TestDetokenize_GateRestoresOnlyPresentKinds(t *testing.T) {
	if m := tokenPatternMask(strings.Repeat("plain text, no placeholders. ", 100)); m != 0 {
		t.Fatalf("plain text selected patterns: %b", m)
	}
	e, _ := newCorpusEngine(t)
	out, err := e.Tokenize("password: Hunter2!Winter and token ghp_" + strings.Repeat("a1B2", 9))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Hunter2!Winter") || strings.Contains(out, "a1B2a1B2") {
		t.Fatalf("a value was not redacted: %q", out)
	}
	if m := tokenPatternMask(out); m&(m-1) == 0 {
		t.Fatalf("expected two kinds of placeholder in %q, mask %b", out, m)
	}
	if got := e.Detokenize(out); !strings.Contains(got, "Hunter2!Winter") || !strings.Contains(got, "ghp_"+strings.Repeat("a1B2", 9)) {
		t.Fatalf("round trip lost a value: %q", got)
	}
}

// oldSpans is what the old single-regex matching gave: for each match of
// re, the first group that matched.
func oldSpans(re *regexp.Regexp, text string) [][2]int {
	var out [][2]int
	for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
		for g := 1; 2*g+1 < len(m); g++ {
			if m[2*g] != -1 {
				out = append(out, [2]int{m[2*g], m[2*g+1]})
				break
			}
		}
	}
	return out
}

func newSpans(ms []tokenSpan) [][2]int {
	var out [][2]int
	for _, m := range ms {
		out = append(out, [2]int{m.start, m.end})
	}
	return out
}

// detokenizeEquivalenceTexts glues every placeholder shape to the
// characters that matter for the boundary, in random runs.
func detokenizeEquivalenceTexts(n int) []string {
	samples := []string{"205-555-0123", "eyJredacted12345678." + strings.Repeat("a", 32) + "." + strings.Repeat("b", 32),
		"tok-bearer-" + strings.Repeat("c", 32), "AKIAFAKE0123456789AB", "FAKE-PASSWORD-" + strings.Repeat("d", 24),
		"RZP_LIVE_FAKE0123456789", "rzp_live_FAKEabcdef0123", "0000 1234 5678", "ghp_FAKE" + strings.Repeat("e", 32),
		"02:00:00:aa:bb:cc", "tok-blocked-" + strings.Repeat("f", 32), "tok-blocked-0123456789ab", "FAKEHOST" + strings.Repeat("1", 12) + "$",
		"tok0123456789abcdef", "tok0123456789abcdef.com", "user-0123456789ab", "-----BEGIN REDACTED PRIVATE KEY-----\n" + strings.Repeat("9", 48) + "\n-----END REDACTED PRIVATE KEY-----",
		"FAKE-CPASSWORD-" + strings.Repeat("a", 48), "198.18.0.40", "198.19.12.7", "240.1.2.3", "198.18.0.4000", "240.1.2.30.4", "198.18.0.", "REDACTED-AZUREKEY-" + strings.Repeat("b", 60), "deadfake-dead-fake-snyk-0123456789ab"}
	ctx := []string{"", "", " ", "_", "x", "Z", "9", "1", ".", "(", "\"", "-", ".", "\n", "é", "日", "\xff", "@", "$"}
	rng := rand.New(rand.NewSource(11))
	out := make([]string, n)
	for i := range out {
		var sb strings.Builder
		for k := 0; k < 1+rng.Intn(5); k++ {
			sb.WriteString(ctx[rng.Intn(len(ctx))])
			s := samples[rng.Intn(len(samples))]
			if rng.Intn(4) == 0 { // cut it short sometimes
				s = s[:rng.Intn(len(s))]
			}
			sb.WriteString(s)
			sb.WriteString(ctx[rng.Intn(len(ctx))])
		}
		out[i] = sb.String()
	}
	return out
}

// TestDetokenize_CoreMatchingEqualsRegex: matching each pattern's core and
// checking the boundary in code finds exactly the spans the old
// boundary-prefixed regexes found.
func TestDetokenize_CoreMatchingEqualsRegex(t *testing.T) {
	// The regexes know no boundary between two placeholders; see
	// TestDetokenize_PlaceholderAfterPlaceholder for those texts.
	texts := slices.DeleteFunc(detokenizeEquivalenceTexts(10000), placeholdersTouch)
	if len(texts) < 7000 {
		t.Fatalf("only %d texts left to compare", len(texts))
	}
	checkDetokenizeEquivalence(t, texts)
}

func checkDetokenizeEquivalence(t *testing.T, texts []string) {
	t.Helper()
	bad := 0
	for _, s := range texts {
		mask := tokenPatternMask(s)
		got := newSpans(tokenMatches(s, mask))
		if mask == 0 {
			got = nil
		}
		for _, c := range []struct {
			name      string
			old, new_ [][2]int
		}{
			{"credential", oldSpans(combinedTokenPatternRe, s), got},
			{"domain", oldSpans(domainTokenRe, s), newSpans(coreMatches(domainTokenCore, s))},
			{"email", oldSpans(emailLocalTokenRe, s), newSpans(coreMatches(emailLocalTokenCore, s))},
			{"ipv4", ipv4ReferenceSpans(s), newSpans(ipv4Matches(s))},
		} {
			if !slices.Equal(c.old, c.new_) {
				if bad++; bad <= 5 {
					t.Errorf("%s spans differ on %q:\n old %v\n new %v", c.name, s, c.old, c.new_)
				}
			}
		}
	}
}

var anyPlaceholderRe = regexp.MustCompile(strings.TrimSuffix(placeholderEndRe.String(), "$"))

// placeholdersTouch reports whether a placeholder in s is followed by a
// letter or digit directly.
func placeholdersTouch(s string) bool {
	for _, loc := range anyPlaceholderRe.FindAllStringIndex(s, -1) {
		if loc[1] < len(s) && isAlnumByte(s[loc[1]]) {
			return true
		}
	}
	return false
}

func wholeSpans(re *regexp.Regexp, text string) [][2]int {
	var out [][2]int
	for _, m := range re.FindAllStringIndex(text, -1) {
		out = append(out, [2]int{m[0], m[1]})
	}
	return out
}

// ipv4ReferenceSpans is what ipNetworkTokenCores must match, as one
// pattern with its boundaries in it. The one after a placeholder may be
// the one before the next, so each search starts at the end of the last
// placeholder.
func ipv4ReferenceSpans(text string) (out [][2]int) {
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9])(` + ipNetworkTokenRe.String() + `)(?:$|[^A-Za-z0-9])`)
	for pos := 0; ; {
		m := re.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			return out
		}
		out = append(out, [2]int{pos + m[2], pos + m[3]})
		pos += m[3]
	}
}

func ipv4Matches(text string) []tokenSpan {
	var cands []tokenSpan
	for i, c := range ipNetworkTokenCores {
		cands = c.candidates(text, i, cands)
	}
	return pickMatches(cands)
}
