package redact

import (
	"strings"
	"testing"
)

// The code of the country or an extension in front of a number makes it no
// list of numbers.
func TestUSPhone_NumberBefore(t *testing.T) {
	for _, text := range []string{
		"Fax 1 415 732 2671", "001 415 732 2678", "ext 3 415 732 2671", "tel 011 1 415 732 2671", "1 415 732 2671", "call 1  415 732 2671 now", "2x 1 415 732 2671",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, "732 2") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	unchanged(t, "ports 21 22 443 445 3389", "4 5 256 512 1024", "10 443 732 8080", "443 587 993 2671")
}
