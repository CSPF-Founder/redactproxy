package redact

import "testing"

func TestInternalDomainEndings(t *testing.T) {
	gone := []string{"acmebank", "jane"}
	runLeakCases(t, []leakCase{
		{"corp", "ping dc01.acmebank.corp now", gone, []string{"dc01.", ".corp now"}},
		{"lan", "https://intra.acmebank.lan:8443/x", gone, []string{"https://intra.", ".lan:8443/x"}},
		{"intranet", "wiki.acmebank.intranet", gone, []string{".intranet"}},
		{"localdomain", "db1.acmebank.localdomain", gone, []string{".localdomain"}},
		{"home.arpa", "nas.acmebank.home.arpa", gone, []string{"nas.", ".home.arpa"}},
		{"emails", "jane@acmebank.corp, jane@acmebank.lan", gone, nil},
		{"file name", "nmap_dc01.acmebank.corp_445.xml https://acmebank.corp/", gone, []string{"_445.xml"}},
	})
	e, _ := newTestEngine(t)
	for _, in := range []string{"DC01.ACMEBANK.CORP"} { // restored in lower case, like any domain
		out, err := e.Tokenize(in)
		if err != nil || out == in {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
	runLeakCases(t, same(
		"127.0.0.1 localhost.localdomain localhost", "host.localhost.localdomain", "from reportlab.lib.corp import x", "import acme.tools.lan",
		"reportlab.lib.corp", "this.corp", "self.lan", "a.ip6.arpa",
	))
}
