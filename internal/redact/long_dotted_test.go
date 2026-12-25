package redact

import (
	"strings"
	"testing"
	"time"
)

// The time grows with the length of the text, not with its square.
func TestTokenize_LongDottedRun(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	e, _ := newTestEngine(t)
	for _, unit := range []string{"abcdef.", "ab-cd.", "example.com.", "net.", "co.uk.", "com.abcdef.", "a.test."} {
		cost := func(n int) time.Duration {
			text := strings.Repeat(unit, n/len(unit)) + "x"
			best := time.Hour
			for range 3 {
				start := time.Now()
				if _, err := e.Tokenize(text); err != nil {
					t.Fatalf("%q: %.200v", unit, err)
				}
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := cost(20_000), cost(160_000) // 8 times the text
		if large > 24*small && large > 300*time.Millisecond {
			t.Errorf("%q: %v for 20 KB, %v for 160 KB", unit, small, large)
		}
	}
}
