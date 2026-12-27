package redact

import (
	"strings"
	"testing"
)

func TestLDAPNames_Certificates(t *testing.T) {
	gone := []string{"acmebank", "fjordline"}
	runLeakCases(t, []leakCase{
		{"openssl, spaces", "issuer=DC = local, DC = fjordline, CN = CA", gone, []string{"DC = local, DC = tok", ", CN = CA"}},
		{"slashes", "subject=/DC=com/DC=acmebank/CN=CA", gone, []string{"/DC=com/DC=tok", "/CN=CA"}},
		{"largest first", "DC=com, DC=acmebank, CN=x", gone, []string{"DC=com, DC=tok"}},
		{"largest first, two-part ending", "DC=uk,DC=co,DC=acmebank,DC=ad", gone, []string{"DC=uk,DC=co,DC=tok", ",DC=ad"}},
		{"smallest first, spaces", "CN = x, DC = ad, DC = acmebank, DC = com", gone, []string{"DC = ad, DC = tok"}},
		{"plus", "DC=acmebank+DC=com", gone, nil},
	})
	runLeakCases(t, same("dc = 5, dc = 6", "DC = 12V, DC = 24V", "/DC=1/DC=2", "dc = conn, dc = open"))
	e, _ := newTestEngine(t)
	host, _ := e.Tokenize("fjordline.local")
	if out, _ := e.Tokenize("DC = local, DC = fjordline"); out != "DC = local, DC = "+strings.TrimSuffix(host, ".local") {
		t.Errorf("host %q, name %q", host, out)
	}
}
