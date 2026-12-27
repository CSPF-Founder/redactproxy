package redact

import (
	"strings"
	"testing"
)

// An address joined to a word, or with dashes, once its network is known: in
// the store, in the same text, or in an earlier message.
func TestGluedAddress_KnownNetwork(t *testing.T) {
	forms := []string{
		"host10.1.2.3", "ssh web10.1.2.77 now", "scan_10-1-2-3.xml", "/loot/nmap-10-1-2-3/x", "10-1-2-3.txt", "host10-1-2-3", `{"f":"scan_10-1-2-3.xml"}`, "db10.1.2.3:5432", "HOST10.1.2.3_x", "x-10-1-2-3-y", "+host10.1.2.3", "2024_10-1-2-3.xml",
	}
	for _, f := range forms {
		unchanged(t, f)
		for _, text := range []string{"up 10.1.2.9\n" + f, f + "\nup 10.1.2.9"} {
			sent, back := sendOnce(t, text)
			if strings.Contains(sent, "10.1.2") || strings.Contains(sent, "10-1-2") || back != text {
				t.Errorf("%q was sent as %q and came back as %q", text, sent, back)
			}
		}
		// Seen before its network was.
		e, _ := newTestEngine(t)
		first, _ := e.Tokenize(f)
		_, _ = e.Tokenize("up 10.1.2.9")
		again, _ := e.Tokenize(f)
		if first != f || strings.Contains(again, "10.1.2") || strings.Contains(again, "10-1-2") || e.Detokenize(again) != f {
			t.Errorf("%q was sent as %q, later as %q, back as %q", f, first, again, e.Detokenize(again))
		}
	}
	// Not one: a version, a longer row of numbers, a date.
	for _, f := range []string{"v10.1.2.3", "ver10.1.2.3", "2024-10-1-2-3", "10-1-2-3-4", "host910.1.2.3", "a10-1-2-300", "10-1-2", "release-10-1-2-3", "x010-1-2-3"} {
		if sent, _ := sendOnce(t, "up 10.1.2.9\n"+f); !strings.HasSuffix(sent, "\n"+f) {
			t.Errorf("%q was sent as %q", f, sent)
		}
	}
}
