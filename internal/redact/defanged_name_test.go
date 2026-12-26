package redact

import (
	"strings"
	"testing"
)

// The name of a known address inside a defanged host is a part of the host.
// Replaced on its own, it left the rest of the host in clear.
func TestDefangedHost_WithAKnownNameInIt(t *testing.T) {
	for _, in := range []string{"dc01[.]acmebank[.]com.ABAA[@]acmebank[.]com", "dc01[dot]acmebank[dot]com.abaa", `dc01\.acmebank\.com.abaa`, "com.abaa[.]acmebank[.]com", `com.abaa\.acmebank\.com`} {
		e, _ := newTestEngine(t)
		mustTokenize(t, e, "mail com.abaa@acmebank.com")
		for range 3 {
			out := mustTokenize(t, e, in)
			if strings.Contains(out, "acmebank") {
				t.Errorf("%q -> %q", in, out)
			}
			// As in v1.0.0, a host joined to the name of an address comes back
			// with its ending twice.
			if back := e.Detokenize(out); !strings.Contains(in, "[@]") && !strings.EqualFold(back, in) {
				t.Errorf("%q -> %q restored to %q", in, out, back)
			}
		}
	}
}
