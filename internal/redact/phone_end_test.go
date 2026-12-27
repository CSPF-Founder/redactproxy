package redact

import (
	"strings"
	"testing"
)

func TestPhoneFollowedByOther(t *testing.T) {
	e, _ := newTestEngine(t)
	for in, tail := range map[string]string{
		"+91 98450 12345 2 times": " 2 times", "+91 98450 12345 2026-01-05": " 2026-01-05", "+33 1 42 68 53 00 12h": " 12h",
		"+31 20 624 7719 5x": " 5x", "+44 20 7946 0958 3 calls": " 3 calls", "+44 (0)20 7946 0958 3 calls": " 3 calls",
	} {
		out, err := e.Tokenize(in)
		if err != nil || !strings.HasSuffix(out, tail) || !strings.HasSuffix(e.Detokenize(out), tail) || strings.Contains(out, in[4:12]) {
			t.Errorf("%q -> %q -> %q, %v", in, out, e.Detokenize(out), err)
		}
	}
	for in, gone := range map[string]string{
		"+91 98450 12345 2A02:1234:5678:9ABC::1": "5678", "+91 98450 12345 10.1.2.3 up": "10.1.2", "+91-98450-12345,10.1.2.3": "10.1.2",
	} {
		if out, err := e.Tokenize(in); err != nil || strings.Contains(out, gone) || strings.Contains(out, "98450") {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
}
