package main

import (
	"bufio"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestCleanDomain(t *testing.T) {
	for in, want := range map[string]string{
		"acmebank.com": "acmebank.com", "https://acmebank.com/": "acmebank.com", "*.acmebank.com": "acmebank.com", "https://bob@acmebank.com:8443/x?y#z": "acmebank.com", "bob@acmebank.do": "acmebank.do",
		"acmebank.ai/": "acmebank.ai", "acmebank.ai.": "acmebank.ai", ".acmebank.sh": "acmebank.sh", "@acmebank.sh": "acmebank.sh", "HTTPS://AcmeBank.com": "AcmeBank.com", "acmebank.com:443": "acmebank.com", " acmebank.com ": "acmebank.com",
		"//acmebank.com": "acmebank.com", "acme.corp": "acme.corp", "www.acmebank.com": "www.acmebank.com", "acmebank": "acmebank", "müller.de": "müller.de", "*.*.acmebank.com": "acmebank.com", "Acme Bank": "Acme Bank", `ACMEBANK\jdoe`: `ACMEBANK\jdoe`, "o'neil.com": "o'neil.com", "Acme, Inc": "Acme, Inc", "bank_intra": "bank_intra",
	} {
		if got, err := cleanDomain(in); err != nil || got != want {
			t.Errorf("%q gave %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"https://", "acme bank.com", "*", "10.1.2.3", "10.1.2.0/24", "a*b.com", "acmebank.com, acmebank.org", "bob@", "...", ".local", "*.corp", ".", "acmebank.com;acmebank.org"} {
		if got, err := cleanDomain(in); err == nil {
			t.Errorf("%q was taken as %q", in, got)
		}
	}
}

// Every form of a domain typed in the wizard or after --domain works.
func TestDomainEntries_Work(t *testing.T) {
	const text = "visit acmebank.ai and www.foobank.sh, zzbank.do, barbank.ai, qqbank.ai"
	const typed = "https://acmebank.ai\n*.foobank.sh\nbob@zzbank.do\nacme bank.com\nbarbank.ai/\nqqbank.ai.\n\n"
	var entries []rules.Entry
	if n := promptLines(bufio.NewReader(strings.NewReader(typed)), "Domains:", "", true, &entries); n != 5 {
		t.Fatalf("%d entries: %v", n, entries)
	}
	t.Chdir(t.TempDir())
	data := t.TempDir()
	for _, value := range strings.Fields(strings.Replace(typed, "acme bank.com\n", "", 1)) {
		if err := rulesAdd([]string{"--data-dir", data, "--engagement", "e", "--domain", value}, false); err != nil {
			t.Errorf("%q: %v", value, err)
		}
	}
	if err := rulesAdd([]string{"--data-dir", data, "--engagement", "e", "--domain", "acme bank.com"}, false); err == nil {
		t.Error("a domain with a space was added")
	}
	path, _ := rulesPathFor(data, "e")
	saved, err := rules.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*rules.Config{"wizard": {Block: entries}, "rules block": saved} {
		compiled, err := cfg.Compile()
		if err != nil {
			t.Fatal(err)
		}
		e := redact.New(testTokenStore(t), buildDetectors(compiled)...)
		if out, err := e.Tokenize(text); err != nil || strings.Contains(out, "bank") {
			t.Errorf("%s: sent as %q, %v", name, out, err)
		}
	}
}

func testTokenStore(t *testing.T) *tokenstore.Store {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
