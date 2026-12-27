package redact

import (
	"regexp"
	"testing"
)

// The name of an address whose domain is a blocked name without an ending has
// one placeholder, on every call and in every letter case.
func TestCutEmail_OnePlaceholderForTheName(t *testing.T) {
	spellings := []string{"Jane.Roe@widgetcorp", "jane.roe@widgetcorp", "JANE.ROE@widgetcorp"}
	name := regexp.MustCompile(`user-[0-9a-f]{12}`)
	for first := range spellings {
		e, _ := newTestEngineWithDetectors(t, append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)widgetcorp`)})))
		want := name.FindString(mustTokenize(t, e, spellings[first]))
		if want == "" {
			t.Fatalf("%q: the name is sent", spellings[first])
		}
		for range 2 {
			for i := range spellings {
				in := spellings[(first+i)%len(spellings)]
				for _, form := range []string{in, "mail " + in + ", ok", in + "-fix\nx"} {
					if got := name.FindString(mustTokenize(t, e, form)); got != want {
						t.Errorf("after %q, %q has the placeholder %q, not %q", spellings[first], form, got, want)
					}
				}
			}
		}
	}
}
