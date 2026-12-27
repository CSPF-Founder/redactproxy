package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// "pw=" counts as "pass=" does: the value has to look like a password.
func TestPwParam(t *testing.T) {
	for _, c := range [][2]string{
		{"user=bob&pw=Winter2024x&x=1", "Winter2024x"}, {"https://a.example.com/login?u=1&pw=Harbor%23Lamp42", "Harbor%23Lamp42"}, {"tool --user=bob --pw=Harbor7Lamp --x", "Harbor7Lamp"},
		{"pw=Harbor#Lamp42", "Harbor#Lamp42"}, {"+pw=Harbor#Lamp42", "Harbor#Lamp42"}, {"login: bob, PW=Harbor#Lamp42;", "Harbor#Lamp42"},
	} {
		e, store := newTestEngine(t)
		if out := hidden(t, e, c[0]); !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", c[0], out)
		} else if _, ok := store.LookupToken(c[1]); !ok {
			t.Errorf("%q is not known after %q, sent as %q", c[1], c[0], out)
		}
	}
	unchanged(t, "pw = pw[:-1]", "pw=pw[:-1]", "pw = getpw(name1)", "pw=getpw(name1)", "pw=getpwuid(0)", "pw=self.pw1", "pw=args.pw2", "pw=None", "pw=100", "pw=12px", "pw=pw1", "pw=$PW1", "pw=${PW1}", "(pw=x1*w)", "pw=w*2+1", "pw=changeme",
		"f(pw=password1)", "rpw=Harbor7Lamp", "hpw=Winter2024x")
}
