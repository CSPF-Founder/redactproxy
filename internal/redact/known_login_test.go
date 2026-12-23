package redact

import (
	"strings"
	"testing"
)

// An agent that saw a connection string repeats its login without the
// URL, in its reasoning or a command.
func TestConnectionStringLogin_WithoutTheURL(t *testing.T) {
	e, _ := newTestEngine(t)
	if _, err := e.Tokenize("url: postgres://portal_rw:Copper-Moon-21@db01.acmecorp-fixture.com:5432/portal"); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{"the login is `portal_rw:Copper-Moon-21`, as before", "auth=portal_rw:Copper-Moon-21", "PGPASS is Copper-Moon-21 there"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "Copper") {
			t.Errorf("sent %q", out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("restored %q, want %q", back, in)
		}
	}
}
