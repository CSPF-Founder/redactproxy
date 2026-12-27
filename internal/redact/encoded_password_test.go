package redact

import (
	"strings"
	"testing"
)

// A password stands encoded in a link and plain everywhere else.
func TestLinkPassword_OtherSpelling(t *testing.T) {
	const link, sentence = "https://bob:Winter%232024x@portal.acmebank.com/", "we use Winter#2024x here"
	for _, order := range [][]string{{link, sentence, "password=Winter#2024x"}, {sentence + " password=Winter#2024x", link, "see Winter%232024x"}, {link, "see winter%232024x and Winter%232024x"}} {
		e, _ := newTestEngine(t)
		for _, text := range order {
			if out := hidden(t, e, text); strings.Contains(out, "Winter") {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	for _, c := range [][2]string{
		{"postgres://app:P%40ss%2Fw0rd@db01.acmebank.com/x", "is P@ss/w0rd ok"}, {"password='P@ss/w0rd'", "https://portal.example.com/?p=P%40ss%2Fw0rd"}, {"password='P@ss/w0rd'", "p=P%40ss%2fw0rd"}, {"password='a b+c9!x'", "p=a%20b%2Bc9%21x"}, {"password='a b+c9!x'", "p=a+b%2Bc9!x"},
	} {
		e, _ := newTestEngine(t)
		p := e.NewPass()
		if _, err := p.Tokenize(c[1]); err != nil {
			t.Fatal(err)
		}
		hidden(t, e, c[0])
		if !p.Stale() {
			t.Errorf("%q: earlier text is not read again", c[1])
		}
		if out := hidden(t, e, c[1]); strings.Contains(out, "w0rd") || strings.Contains(out, "9%21x") || strings.Contains(out, "9!x") {
			t.Errorf("%q was sent as %q", c[1], out)
		}
	}
	// A "%" that encodes nothing, and one that gives an everyday word.
	e, _ := newTestEngine(t)
	hidden(t, e, "https://bob:100%25@portal.acmebank.com/ https://bob:p%61ss@x.acmebank.com/ password='50%off%zz9'")
	unchanged(t, "a pass at 100% speed")
	if out := hidden(t, e, "a pass at 100% speed"); out != "a pass at 100% speed" {
		t.Errorf("sent as %q", out)
	}
}
