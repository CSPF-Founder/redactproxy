package redact

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A model writes the first half of an address's placeholder on its own
// ("ls /home/user-<hex>"). It is restored to the name, and a tool's output
// brings the name back.
func TestEmailName_RestoredOnItsOwn(t *testing.T) {
	texts := []string{"drwx NAME NAME 4096", "/home/NAME/.ssh", "uid=1001(NAME) gid=1001(NAME)", `{"user":"NAME"}`, `on\nNAME`, "NAME:x:1001:1001::/home/NAME:/bin/bash", "NAME"}
	for _, name := range []string{"jroe2", "jane_roe", "tina_falk", "bsmith", "jane.roe", "t.falk7"} {
		path := filepath.Join(t.TempDir(), "t.db")
		store, err := tokenstore.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		e := New(store, DefaultDetectors()...)
		sent, _ := e.Tokenize("mail " + name + "@acmebank.com")
		token, _ := store.LookupToken(name + "@acmebank.com")
		whole := strings.TrimPrefix(sent, "mail ")
		before, _ := e.Tokenize("dir " + name)

		// With its other half, in whatever form, it changes nothing.
		for _, reply := range []string{"write to " + whole + ".", strings.ReplaceAll(whole, "@", "%40"), strings.ReplaceAll(whole, "@", `\u0040`), strings.ReplaceAll(whole, "@", `\@`), "user-000000000000"} {
			if err := e.SaveReply(e.Detokenize(reply), reply); err != nil {
				t.Fatal(err)
			}
		}
		if now, _ := e.Tokenize("dir " + name); now != before {
			t.Errorf("%s: %q became %q with nothing restored on its own", name, before, now)
		}

		reply := "ls /home/" + token
		if err := e.SaveReply(e.Detokenize(reply), reply); err != nil {
			t.Fatal(err)
		}
		check := func(when string) {
			for _, text := range texts {
				in := strings.ReplaceAll(text, "NAME", name)
				if sent, _ := e.Tokenize(in); sent != strings.ReplaceAll(text, "NAME", token) || e.Detokenize(sent) != in {
					t.Errorf("%s: %q was sent as %q, back as %q", when, in, sent, e.Detokenize(sent))
				}
			}
			for _, in := range []string{"x" + name, name + "x", name + "9", "a-" + name, name + "_x", name + "-x"} {
				if sent, _ := e.Tokenize(in); strings.Contains(sent, token) {
					t.Errorf("%s: %q was sent as %q", when, in, sent)
				}
			}
			up := strings.ToUpper(name)
			if sent, _ := e.Tokenize("dir " + up); strings.Contains(sent, up) || e.Detokenize(sent) != "dir "+up {
				t.Errorf("%s: %q was sent as %q", when, up, sent)
			}
			if again, _ := e.Tokenize("mail " + name + "@acmebank.com"); again != sent {
				t.Errorf("%s: the address was sent as %q, then as %q", when, sent, again)
			}
		}
		check("at once")
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if store, err = tokenstore.Open(path); err != nil {
			t.Fatal(err)
		}
		e = New(store, DefaultDetectors()...)
		check("after a restart")
		e.SetAllowPatterns(allowed("acmebank.com"))
		if sent, _ := e.Tokenize("dir " + name); name != "jane.roe" && sent != "dir "+name {
			t.Errorf("%s: sent as %q with the domain allowed", name, sent)
		}
		e.SetAllowPatterns(nil)
		if _, err := store.Delete(name + "@acmebank.com"); err != nil {
			t.Fatal(err)
		}
		if sent, _ := e.Tokenize("dir " + name); sent != "dir "+name {
			t.Errorf("%s: sent as %q after its placeholder was removed", name, sent)
		}
		store.Close()
	}
}

func TestEmailName_EverydayNamesStay(t *testing.T) {
	for _, name := range []string{"admin", "test", "backup", "info", "support", "bob", "report", "service", "root"} {
		e, store := newTestEngine(t)
		_, _ = e.Tokenize("mail " + name + "@acmebank.com")
		token, _ := store.LookupToken(name + "@acmebank.com")
		reply := "ls /home/" + token
		if err := e.SaveReply(e.Detokenize(reply), reply); err != nil {
			t.Fatal(err)
		}
		if sent, _ := e.Tokenize("the " + name + " is done"); sent != "the "+name+" is done" {
			t.Errorf("%s: sent as %q", name, sent)
		}
	}
}
