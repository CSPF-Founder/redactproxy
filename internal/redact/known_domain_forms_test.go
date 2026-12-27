package redact

import (
	"strings"
	"testing"
)

// A domain has one placeholder in all its forms, also when the login that
// names it is known already.
func TestKnownLogin_DomainInOtherForms(t *testing.T) {
	logins := []string{`[+] ACMEBANK\jdoe:Winter7!xR`, `whoami` + "\n" + `acmebank\jdoe`, "https://acmebank.sharepoint.com/ and acmebank.com"}
	forms := []string{"DC=acmebank,DC=local", "CN=jane,OU=IT,DC=corp,DC=acmebank,DC=local", "DC=local,DC=acmebank", "DC = acmebank, DC = local", "acmebank[.]local", "dc01[.]acmebank[.]local", `acmebank\.local`, "acmebank[dot]local", "acmebank.local", "ldap://dc01/DC=acmebank,DC=local", "dc01.acmebank.local", "bob@acmebank.local"}
	for _, login := range logins {
		e, _ := newTestEngine(t)
		mustTokenize(t, e, login)
		want := mustTokenize(t, e, "dc01.acmebank.local")
		label := strings.Split(want, ".")[1]
		if !strings.HasPrefix(label, "tok") {
			t.Fatalf("%q", want)
		}
		for _, f := range forms {
			out := mustTokenize(t, e, f+" up")
			if !strings.Contains(out, label) || strings.Contains(strings.ToLower(out), "acmebank") {
				t.Errorf("after %q: %q -> %q, and the domain is %q", login, f, out, label)
			}
			if back := e.Detokenize(out); back != f+" up" {
				t.Errorf("%q -> %q restored to %q", f, out, back)
			}
			if again := mustTokenize(t, e, out); again != out {
				t.Errorf("%q changes to %q when sent again", out, again)
			}
		}
		// The name on its own keeps the one it has.
		if out := mustTokenize(t, e, "NETBIOS name acmebank here"); strings.Contains(out, "acmebank") || strings.Contains(out, label) {
			t.Errorf("the name alone: %q", out)
		}
	}
}

func mustTokenize(t *testing.T, e *Engine, in string) string {
	t.Helper()
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
