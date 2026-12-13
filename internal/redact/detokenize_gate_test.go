package redact

import (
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
