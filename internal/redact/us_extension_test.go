package redact

import (
	"strings"
	"testing"
)

func TestUSPhone_JoinedExtension(t *testing.T) {
	for text, tail := range map[string]string{
		"415-732-2671x9": "x9", "+1 415 732 2671x123": "x123", "(415) 732-2671x12, ok": "x12, ok", "415.732.2671ext9": "ext9", "+14157322671x9": "x9", "+1.4157322671x4412 now": "x4412 now", "415 732 2671X77": "X77", "tel 415-732-2671EXT123456": "EXT123456", "415-732-2671x9\n": "x9\n",
		"415-732-2671 x9": " x9", "415-732-2671 ext. 9": " ext. 9", "415-732-2671#9": "#9", "415-732-2671x": "x",
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, text)
		if strings.Contains(out, "732") && strings.Contains(out, "2671") || !strings.HasSuffix(out, tail) {
			t.Errorf("%q was sent as %q", text, out)
		}
		if first := hidden(t, e, "415-732-2671"); !strings.Contains(stripNonDigits(out), stripNonDigits(first)) {
			t.Errorf("%q has another placeholder: %q and %q", text, out, first)
		}
	}
	unchanged(t, "415-732-2671xyz", "415-732-2671x9abc", "415-732-2671extra", "415-732-26710x9", "415-732-2671x1234567", "0x415-732-2671x9y")
}
