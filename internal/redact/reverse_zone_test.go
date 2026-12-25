package redact

import (
	"strings"
	"testing"
)

func TestReverseZone(t *testing.T) {
	reverse := func(n string) string {
		p := strings.Split(n, ".")
		return p[2] + "." + p[1] + "." + p[0]
	}
	checkKnownForm(t, []string{
		"NET.in-addr.arpa", `zone "NET.in-addr.arpa" {`, "NET.IN-ADDR.ARPA.", "$ORIGIN NET.in-addr.arpa.", "dig axfr @ns1 NET.in-addr.arpa", "_x.NET.in-addr.arpa", "/etc/bind/NET.in-addr.arpa.zone",
		`NET\.in-addr\.arpa`,
	}, []string{
		"1NET.in-addr.arpa", "0-127.NET.in-addr.arpa", "NET.in-addr.arpax", "xNET.in-addr.arpa",
	}, reverse)
	// A full name is replaced as before: read forwards.
	e, _ := newTestEngine(t)
	know(t, e)
	if out := hidden(t, e, "3.2.1.10.in-addr.arpa"); out != "198.18.1.10.in-addr.arpa" {
		t.Errorf("sent as %q", out)
	}
}

func TestReverseZone_AllowedModelAndLater(t *testing.T) {
	for _, allow := range []string{"10.1.2", "10.1.2.0/24"} {
		e, _ := newTestEngine(t)
		know(t, e)
		e.SetAllowPatterns(literal(allow))
		if out := hidden(t, e, "2.1.10.in-addr.arpa"); out != "2.1.10.in-addr.arpa" {
			t.Errorf("%s allowed: sent as %q", allow, out)
		}
	}
	e, _ := newTestEngine(t)
	p := strings.Split(know(t, e), ".")
	for sent, want := range map[string]string{
		p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa": "2.1.10.in-addr.arpa",
		"77.18.198.in-addr.arpa":                         "77.18.198.in-addr.arpa",
	} {
		if got := e.Detokenize(sent); got != want {
			t.Errorf("%q came back as %q, want %q", sent, got, want)
		}
	}
	checkLearnedLater(t, [][3]string{
		{"2.1.10.in-addr.arpa", "10.1.2.9 is up", "2.1.10"},
		{`2\.1\.10\.in-addr\.arpa`, "10.1.2.9 is up", `2\.1\.10`},
	})
}

// Behind an escape that ends in a digit.
func TestKnownForms_AfterEscape(t *testing.T) {
	e, _ := newTestEngine(t)
	know(t, e)
	for _, before := range []string{"%22", "%20", "%2520", `\u0020`, `\x22`, `\u0022`, "%2F", `\n`, "&#34;", "\x1b[31m"} {
		for form, sent := range map[string]string{"10_1_2_3": "198_18_0_3", "2.1.10.in-addr.arpa": "0.18.198.in-addr.arpa"} {
			text := "q=" + before + form + before
			if out := hidden(t, e, text); out != "q="+before+sent+before {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	unchanged(t, "%2210_1_2_3")
}
