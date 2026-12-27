package redact

import (
	"strings"
	"testing"
)

// Found by comparing with v1.0.0; see TestNoWorseThanV100.
func TestLinkLogin_HostStaysHidden(t *testing.T) {
	for text, gone := range map[string][]string{
		"postgres://app:99,Bottles!x@acmebank.in":                       {"acmebank", "Bottles"},
		"http://app:p$word7@erp.acmebank.in:8080/x":                     {"acmebank", "word7"},
		"mysql://app:hunter22@db01:5432:foo/":                           {"hunter22", "db01"},
		"https://john.smith:Pa%23ss9@db01:5432:foo/x?a=b":               {"ss9", "db01"},
		"https://app:ab/cd9XyZ@10.20.4.11:o/r":                          {"cd9XyZ", "10.20.4"},
		"redis://john.smith:p@ss7Word@<host>/":                          {"ss7Word"},
		"http://app:p@ss7Word@{host}/x":                                 {"ss7Word"},
		"ftp://root:p@ss7Word@${DB_HOST}/x?a=b":                         {"ss7Word"},
		"postgres://app:x9!Lamp@${DB_HOST}/erp?owner=jane@acmebank.com": {"x9!Lamp", "acmebank"},
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, text)
		for _, g := range gone {
			if strings.Contains(out, g) {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	unchanged(t, "http://user:${PASS}@github.com/x", "http://${H}:3000/@scope/x.in")
}

func TestPhones_InARowAndWithExtension(t *testing.T) {
	for _, text := range []string{
		"415 732 2671 415 732 2672 415 732 2673", "415 732 2671\t415 732 2672", "ID 415 732 2671 4", "+61 2 9374 4000x12", "+44 20 7946 0958x3", "+91 98450 12345x",
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, text)
		for _, g := range []string{"732 26", "4000", "0958", "98450", "12345"} {
			if strings.Contains(out, g) {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	unchanged(t, "ports 22 443 445 3389 8080", "22 443 445 3389", "443 445 3389 5985", "256 512 1024 2048 4096")
}
