package redact

import (
	"strings"
	"testing"
)

// The client's name in the address of its account at a provider, once a
// domain with that name is known.
func TestTenantName_KnownDomain(t *testing.T) {
	for _, f := range []string{
		"https://acmebank.sharepoint.com/sites/x", "acmebank-my.sharepoint.com", "acmebank.slack.com", "acmebank.okta.com", "acmebank-admin.okta.com", "acmebank.onmicrosoft.com", "bob@acmebank.onmicrosoft.com",
		"acmebank.mail.onmicrosoft.com", "acmebank.my.salesforce.com", "acmebank.lightning.force.com", "acmebank.zoom.us", "https%3A%2F%2Facmebank.sharepoint.com%2Fx", `{"u":"https://ACMEBANK.slack.com"}`,
	} {
		for _, known := range []string{"acmebank.com", "vpn.acmebank.co.uk", "bob@acmebank.net"} {
			for _, text := range []string{"see " + known + " now\n" + f, f + "\nsee " + known + " now"} {
				sent, back := sendOnce(t, text)
				if strings.Contains(strings.ToLower(sent), "acmebank") || !strings.EqualFold(back, text) {
					t.Errorf("%q was sent as %q and came back as %q", text, sent, back)
				}
			}
			e, _ := newTestEngine(t)
			_, _ = e.Tokenize(f)
			_, _ = e.Tokenize("see " + known + " now")
			if again, _ := e.Tokenize(f); strings.Contains(strings.ToLower(again), "acmebank") || !strings.EqualFold(e.Detokenize(again), f) {
				t.Errorf("%q was sent later as %q, back as %q", f, again, e.Detokenize(again))
			}
		}
	}
	// Unknown, an everyday word, a short name, another host.
	for _, c := range [][2]string{{"other.com", "acmebank.sharepoint.com"}, {"support.com", "support.slack.com"}, {"abc.com", "abc.slack.com"}, {"acmebank.com", "myacmebank.slack.com"}, {"grafana.net", "grafana.acmebank.com"}} {
		name, _, _ := strings.Cut(c[1], ".")
		if sent, _ := sendOnce(t, "see "+c[0]+"\n"+c[1]); !strings.Contains(sent, "\n"+name+".") {
			t.Errorf("%q was sent as %q", c[1], sent)
		}
	}
}
