package redact

import (
	"strings"
	"testing"
)

// A file named after a domain, with a "-" behind it, once the domain is known.
func TestDomainInFileName_Known(t *testing.T) {
	for _, f := range []string{
		"acmebank.com-backup.sql", "/loot/www.acmebank.com-2024.tar.gz", "acmebank.com-access.log.1", `{"f":"acmebank.com-backup.sql"}`, "+acmebank.com-backup.sql", "scan-vpn.acmebank.com-tcp.nmap.xml", "ACMEBANK.com-backup.sql", "nmap.acmebank.com-1.2.xml",
	} {
		unchanged(t, f)
		for _, text := range []string{"see acmebank.com now\n" + f, f + "\nsee acmebank.com now"} {
			sent, back := sendOnce(t, text)
			if strings.Contains(strings.ToLower(sent), "acmebank") || !strings.EqualFold(back, text) || !strings.Contains(sent, ".com-") {
				t.Errorf("%q was sent as %q and came back as %q", text, sent, back)
			}
		}
		e, _ := newTestEngine(t)
		first, _ := e.Tokenize(f)
		_, _ = e.Tokenize("see acmebank.com now")
		again, _ := e.Tokenize(f)
		if first != f || strings.Contains(strings.ToLower(again), "acmebank") || !strings.EqualFold(e.Detokenize(again), f) {
			t.Errorf("%q was sent as %q, later as %q, back as %q", f, first, again, e.Detokenize(again))
		}
	}
	for _, c := range [][2]string{{"999testmod.com", "go1.999testmod.com-arm.tar.gz"}, {"testmod.com", "v1.2testmod.com-rc.zip"}, {"acmebank.com", "acmebank.company-x.txt"}, {"acmebank.com", "notacmebank.com-x.txt"}} {
		if sent, _ := sendOnce(t, "https://"+c[0]+"/\n"+c[1]); !strings.HasSuffix(sent, "\n"+c[1]) {
			t.Errorf("%q was sent as %q", c[1], sent)
		}
	}
}
