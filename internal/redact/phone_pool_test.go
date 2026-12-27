package redact

import (
	"fmt"
	"strings"
	"testing"
)

// A phone list of a large organization must not use up the placeholders:
// from then on every request with a new number would be blocked.
func TestPhonePlaceholders_ManyNumbers(t *testing.T) {
	e, _ := newTestEngine(t)
	var b strings.Builder
	for i := range 7000 {
		fmt.Fprintf(&b, "415-732-%04d\n", i)
	}
	for i := range 7000 {
		fmt.Fprintf(&b, "+91 98455 4%04d\n", i)
	}
	text := b.String()
	out, err := e.Tokenize(text)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(out) {
		if strings.Contains(text, line) {
			t.Errorf("%q is left", line)
		}
	}
	seen := map[string]bool{}
	for line := range strings.Lines(out) {
		if seen[line] {
			t.Fatalf("two numbers have the placeholder %s", line)
		}
		seen[line] = true
	}
	if back := e.Detokenize(out); back != text {
		t.Error("not restored exactly")
	}
}
