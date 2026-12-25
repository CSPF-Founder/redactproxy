package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestLDAPTools_Password(t *testing.T) {
	for _, c := range []string{
		"ldapsearch -x -H ldap://10.1.2.3 -D 'cn=bob,dc=acmebank,dc=com' -w %", "ldapsearch -x -w % -D cn=bob,dc=acmebank,dc=com -b dc=acmebank,dc=com '(objectClass=*)'", "ldapadd -x -D cn=a -w % -f x.ldif", "ldapmodify -w % -f x", "ldapdelete -D 'cn=a b' -w % cn=x", "ldapwhoami -x -w %",
		"ldappasswd -x -D cn=a -w OldOne77 -s % cn=b", "ldappasswd -a % -s NewOne88 cn=b", "ldapsearch -LLL \\\n  -x -w % \\\n  -b dc=x", "ldapsearch -xw %", `{"command":"ldapsearch -x -w % -b dc=x"}`,
	} {
		for _, pass := range []string{"'Harbor!Lamp42'", "Harbor!Lamp42", "'Harbor Lamp;42'"} {
			text := strings.Replace(c, "%", pass, 1)
			e, store := newTestEngine(t)
			out := hidden(t, e, text)
			if _, ok := store.LookupToken(strings.Trim(pass, "'")); !ok || strings.Contains(out, "Harbor") {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	for _, text := range []string{"ldapsearch -x -W -D cn=a -b dc=x", "ldapsearch -y pass1.txt -x", "ldapsearch -s base1sub -x", "ldapsearch -x -w $PASS", "ldapsearch -a always1x", "the ldapsearch tool -wide", "ldapsearch -x -w", "ldapsearch -x; grep -w Harbor2030 x", "ldapsearch -b 'a -w Harbor2030' -x"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
