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

// Once the name has a placeholder, it has it everywhere: a model writes the
// placeholder on its own, it is restored, and the agent sends the name back
// as history.
func TestTenantName_OnItsOwn(t *testing.T) {
	const seen = "vpn.acmebank.com and https://acmebank-my.sharepoint.com/x"
	bare := []string{
		"the tenant is acmebank.", "`acmebank`-my is the site", "acmebank-my", "/opt/acmebank/x", "ACMEBANK and AcmeBank", `{"name":"acmebank"}`, "acmebank_backup", `on\nacmebank`,
	}
	for _, text := range bare {
		for _, in := range []string{seen + "\n" + text, text + "\n" + seen} {
			if sent, back := sendOnce(t, in); strings.Contains(strings.ToLower(sent), "acmebank") || back != in {
				t.Errorf("%q was sent as %q and came back as %q", in, sent, back)
			}
		}
		e, _ := newTestEngine(t)
		_, _ = e.Tokenize("vpn.acmebank.com")
		if sent, _ := e.Tokenize(text); sent != text {
			t.Errorf("%q was sent as %q before the name had a placeholder", text, sent)
		}
		first, _ := e.Tokenize(seen)
		sent, _ := e.Tokenize(text)
		if strings.Contains(strings.ToLower(sent), "acmebank") || e.Detokenize(sent) != text {
			t.Errorf("%q was sent as %q, back as %q", text, sent, e.Detokenize(sent))
		}
		if again, _ := e.Tokenize(seen); again != first {
			t.Errorf("%q was sent first as %q, then as %q", seen, first, again)
		}
	}
	// Restored, and sent back.
	e, store := newTestEngine(t)
	_, _ = e.Tokenize(seen)
	token, ok := store.LookupToken("acmebank")
	if !ok {
		t.Fatal("no placeholder")
	}
	reply := "is the token `" + token + "` and then -my?"
	if sent, _ := e.Tokenize(e.Detokenize(reply)); sent != reply {
		t.Errorf("%q was sent back as %q", reply, sent)
	}
	for _, other := range []string{"myacmebank", "acmebanking", "acmebank2"} {
		if sent, _ := e.Tokenize(other); sent != other {
			t.Errorf("%q was sent as %q", other, sent)
		}
	}
	for _, in := range []string{"portal.acmebank.com", "jane.roe@acmebank.com", `ACMEBANK\jdoe`} {
		if sent, _ := e.Tokenize(in); strings.Contains(strings.ToLower(sent), "acmebank") || e.Detokenize(sent) != in {
			t.Errorf("%q was sent as %q", in, sent)
		}
	}
}
