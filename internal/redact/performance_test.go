package redact

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Detectors run in parallel (see collectDetections). This test times the
// full set run one detector after another and through collectDetections,
// on the same text and the same machine, so it holds however fast the
// machine is: if detector execution ever goes back to sequential, the two
// times are the same.

func perfEngine(t *testing.T, detectors []Detector) *Engine {
	t.Helper()
	dir := t.TempDir()
	store, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return New(store, detectors...)
}

// bestOf returns the shortest of n runs of f, which other work on a
// shared CI machine disturbs least.
func bestOf(n int, f func()) time.Duration {
	var best time.Duration
	for i := 0; i < n; i++ {
		start := time.Now()
		f()
		if d := time.Since(start); i == 0 || d < best {
			best = d
		}
	}
	return best
}

func TestCollectDetections_RunsDetectorsInParallel(t *testing.T) {
	if testing.Short() {
		t.Skip("timing-sensitive, skipped in -short")
	}
	if runtime.GOMAXPROCS(0) < 4 {
		t.Skip("needs at least 4 CPUs to tell parallel from sequential")
	}

	text := buildBenchText(20) // ~20KB of realistic mixed report text
	detectors := DefaultDetectors()
	e := perfEngine(t, detectors)

	// Not through Tokenize, whose cache answers every run of the same
	// text after the first.
	const runs = 5
	sequential := bestOf(runs, func() {
		for _, d := range detectors {
			if _, err := d.Detect(text); err != nil {
				t.Fatal(err)
			}
		}
	})
	parallel := bestOf(runs, func() {
		if _, err := e.collectDetections(text); err != nil {
			t.Fatal(err)
		}
	})

	ratio := float64(parallel) / float64(sequential)
	t.Logf("%d detectors: %v one by one, %v in parallel (%.2f)", len(detectors), sequential, parallel, ratio)

	// About 0.3 on 4 CPUs. A generous limit: this only has to notice
	// sequential execution, not measure how parallel it is.
	if ratio > 0.75 {
		t.Errorf("collectDetections took %.2f of the time of running the detectors one by one, "+
			"want at most 0.75; do they still run in parallel? See collectDetections in engine.go", ratio)
	}
}
