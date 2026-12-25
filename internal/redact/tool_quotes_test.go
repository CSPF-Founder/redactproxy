package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Only the password in quotes, as it is typed for one with a "!".
func TestImpacket_QuotedPassword(t *testing.T) {
	for _, pass := range []string{"Harbor!Lamp42", "Harbor Lamp 42", "Harbor@Lamp42", "Harbor:Lamp42", "Harbor/Lamp42", "a@b:c/d e!9", "Harbor;Lamp|42", "Harbor#42&x"} {
		for _, form := range []string{
			"impacket-psexec acmebank.com/bob:'%'@10.1.2.3", `secretsdump.py acmebank.com/bob:"%"@10.1.2.3`, "secretsdump.py 'acmebank.com/bob':'%'@10.1.2.3", "GetUserSPNs.py acmebank.com/bob:'%' -dc-ip 10.1.2.3", "psexec.py ACMEBANK/Administrator:'%'@10.1.2.3 cmd",
			`{"command":"psexec.py acmebank.com/bob:'%'@10.1.2.3"}`, `{"command":"psexec.py acmebank.com/bob:\"%\"@10.1.2.3"}`, "wmiexec.py -k bob:'%'@dc01.acmebank.com", "secretsdump.py 'acmebank.com/bob:%'@10.1.2.3", "secretsdump.py 'acmebank.com/bob:%@10.1.2.3'", `getTGT.py "acmebank.com/bob":"%"`,
		} {
			text := strings.Replace(form, "%", pass, 1)
			e, store := newTestEngine(t)
			out := hidden(t, e, text)
			_, stored := store.LookupToken(pass)
			if !stored || strings.Contains(out, "Harbor") || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
				t.Errorf("%q was sent as %q", text, out)
			}
			if q := form[strings.Index(form, "%")-1]; q != ':' && !strings.Contains(out, string(q)+tokenstore.TokenPasswordPrefix) {
				t.Errorf("the quotes of %q are gone: %q", text, out)
			}
		}
	}
	for _, text := range []string{"secretsdump.py acmebank.com/bob:'$PASS'@10.1.2.3", "psexec.py acmebank.com/bob:''@10.1.2.3", "GetUserSPNs.py acmebank.com/bob -dc-ip 10.1.2.3", `x.py a:'b'`, "psexec.py acmebank.com/bob:\"$P\"@10.1.2.3", "setup.py key:'some value'"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
