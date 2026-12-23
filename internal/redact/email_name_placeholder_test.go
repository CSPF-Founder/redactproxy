package redact

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestEmailName_HoldsNoPlaceholder(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"address before", `10\.1\.2\.3_jane\.roe@acmecorp-fixture\.com`, []string{`10\.1`, "jane", "roe", "acmecorp"}, nil},
		{"host before", `portal\.acmecorp-fixture\.com\.jane\.roe@acmecorp-fixture\.com`, []string{"jane", "roe", "acmecorp"}, nil},
		{"address before, plain", `10.1.2.3_jane.roe@acmecorp-fixture.com`, []string{"10.1", "jane", "roe", "acmecorp"}, nil},
		{"domain only escaped", `10.1.2.3_jane.roe@acmecorp-fixture\.com`, []string{"10.1", "jane", "roe", "acmecorp"}, nil},
	})
}

// Whatever is glued together, the text comes back, and no stored value
// holds a placeholder: it would be restored to that placeholder.
func TestGluedValues_Random(t *testing.T) {
	parts := []string{"10.1.2.3", `10\.1\.2\.3`, "jane.roe@acmecorp-fixture.com", `jane\.roe@acmecorp-fixture\.com`, `portal\.acmecorp-fixture\.com`,
		"web.acmecorp-fixture.com", b64("DB_HOST=10.20.30.40 and more"), "password=Winter#2024! ", "212-734-2196", "zorblax",
		"https://web.acmecorp-fixture.com", "http://10.1.2.3"}
	glue := []string{"", "", "_", ".", `\.`, "-", " ", "@", "/", ":", "x", "1", "%40", `\n`}
	r := rand.New(rand.NewSource(9))
	for range 25 {
		e, store := newTestEngine(t)
		e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)zorblax")})))
		for range 60 {
			var b strings.Builder
			for range 1 + r.Intn(5) {
				b.WriteString(parts[r.Intn(len(parts))] + glue[r.Intn(len(glue))])
			}
			in := b.String()
			out, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			if back := e.Detokenize(out); !strings.EqualFold(back, in) {
				t.Errorf("restored\n     %q\nwant %q\nfrom %q", back, in, out)
			}
		}
		entries, err := store.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, en := range entries {
			for _, other := range entries {
				if strings.Contains(en.Real, other.Token) {
					t.Errorf("stored value %q holds the placeholder %q", en.Real, other.Token)
				}
			}
			if strings.Contains(en.Real, `198\.18`) {
				t.Errorf("stored value %q holds an escaped placeholder", en.Real)
			}
		}
	}
}
