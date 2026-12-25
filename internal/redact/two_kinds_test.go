package redact

import (
	"strings"
	"testing"
)

// One value that is a password in one place and an email address in
// another, or on the block list.
func TestEmail_AlsoAnotherKind(t *testing.T) {
	for _, address := range []string{"svc.backup@acmebank.com", "svc.backup7@gmail.com", "svc.backup@mail.acmebank.co.uk"} {
		asPassword := []string{"curl -u bob:" + address + " https://10.1.2.3", "sshpass -p '" + address + "' ssh x", "password=" + address}
		asEmail := []string{"owner: " + address, "<" + address + ">, x", "mailto:" + address + "?subject=x", address}
		for i := range asPassword {
			for _, order := range [][]string{append([]string{asPassword[i]}, asEmail...), append(append([]string{}, asEmail...), asPassword[i], asEmail[0])} {
				e, _ := newTestEngine(t)
				for _, text := range order {
					if out := hidden(t, e, text); strings.Contains(out, "backup") {
						t.Errorf("%q was sent as %q", text, out)
					}
				}
			}
		}
		e, _ := newTestEngine(t)
		e.SetDetectors(append(DefaultDetectors(), NewBlockDetector(literalAnywhere(address))))
		for _, text := range asEmail {
			hidden(t, e, text)
		}
		e.SetDetectors(DefaultDetectors())
		for _, text := range asEmail {
			hidden(t, e, text)
		}
	}
	// Cut off, where only the domain's block rule fires.
	e, _ := newTestEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector(literalAnywhere("acmecorp"))))
	hidden(t, e, "password='jane.roe@acmecorp'")
	hidden(t, e, "jane.roe@acmecorp-fix")
}

func TestUSPhone_CodeBeforeBracket(t *testing.T) {
	for _, text := range []string{"+1(415) 732-2671", "+1(415)732-2671", "1(415) 732-2671", "tel:+1(415)732-2671", "%2B1(415)732-2671", "+1 (415) 732-2671", "(415) 732-2671"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, "732") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
