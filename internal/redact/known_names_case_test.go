package redact

import (
	"strings"
	"testing"
)

func TestKnownNames_AnyLetterCase(t *testing.T) {
	for _, learn := range []string{"[+] acmebank\\jsmith:Harbor!Lamp42", "User: ACMEBANK\\JSmith", "$ whoami\nAcmeBank\\jSmith"} {
		for _, text := range []string{"JSmith logged in", "jsmith, JSMITH, Jsmith, jsMITH", "the AcmeBank and ACMEbank domain", `C:\Users\JSmith\x`, `acmebank\JSmith`, `ACMEBANK\nwilson`} {
			e, _ := newTestEngine(t)
			p := e.NewPass()
			if _, err := p.Tokenize(text); err != nil {
				t.Fatal(err)
			}
			hidden(t, e, learn)
			if !p.Stale() {
				t.Errorf("%q is not read again after %q", text, learn)
			}
			if out := strings.ToLower(hidden(t, e, text)); strings.Contains(out, "smith") || strings.Contains(out, "acmebank") || strings.Contains(out, "wilson") {
				t.Errorf("after %q, %q was sent as %q", learn, text, out)
			}
		}
		e, _ := newTestEngine(t)
		hidden(t, e, learn)
		for _, text := range []string{"JSmithson", "xJSmith", "JSmith_x", "a-JSmith", "AcmeBanking"} {
			if out := hidden(t, e, text); out != text {
				t.Errorf("after %q, %q was sent as %q", learn, text, out)
			}
		}
	}
	e, _ := newTestEngine(t)
	hidden(t, e, "[+] ORANGE\\mark:Harbor!Lamp42 [+] ORANGE\\bob:x9!yZ")
	unchanged(t, "Mark the Orange line, BOB")
	if out := hidden(t, e, "Mark the Orange line, Bob"); out != "Mark the Orange line, Bob" {
		t.Errorf("sent as %q", out)
	}
}
