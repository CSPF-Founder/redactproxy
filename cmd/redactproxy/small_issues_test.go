package main

import (
	"os"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestShowCommands_RefuseExtraWords(t *testing.T) {
	data := t.TempDir()
	t.Chdir(t.TempDir())
	if err := rulesAdd([]string{"--data-dir", data, "--engagement", "eng-014", "Acme Corp"}, false); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func([]string) error{"rules show": rulesShow, "rules validate": rulesValidate, "tokens show": tokensShow} {
		err := run([]string{"--data-dir", data, "extra", "--engagement", "eng-014"})
		if err == nil || !strings.Contains(err.Error(), `"extra"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestConsole_TokensRemove(t *testing.T) {
	store := openConsoleTestStore(t)
	for _, line := range []string{"tokens remove acmebank.com", "tokens remove 'acmebank.com'"} {
		if _, err := store.GetOrCreateToken("acmebank.com", tokenstore.EntityDomain); err != nil {
			t.Fatal(err)
		}
		captureStdout(t, func() { handleConsoleLine(store, "e", "/x/tokens.db", "/x/rules.json", line) })
		if _, ok := store.LookupToken("acmebank.com"); ok {
			t.Errorf("%q removed nothing", line)
		}
	}
	if _, err := store.GetOrCreateToken("acmebank.com", tokenstore.EntityDomain); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"tokens", "tokens show", "show"} {
		if out := captureStdout(t, func() { handleConsoleLine(store, "e", "/x/tokens.db", "/x/rules.json", line) }); !strings.Contains(out, "acmebank.com") {
			t.Errorf("%q printed %q", line, out)
		}
	}
}

func TestStdinIsTerminal_NotDevNull(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	orig := os.Stdin
	os.Stdin = null
	defer func() { os.Stdin = orig }()
	if stdinIsTerminal() {
		t.Error("/dev/null counts as a terminal")
	}
}

func TestWizard_SaysWhatTheMarkerHolds(t *testing.T) {
	t.Chdir(t.TempDir())
	if got := markerNote("eng-1"); strings.Contains(got, "now remembers") || !strings.Contains(got, "--engagement eng-1") {
		t.Errorf("without a marker: %q", got)
	}
	if err := os.WriteFile(engagementMarkerFile, []byte("eng-1\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if got := markerNote("eng-1"); !strings.Contains(got, "now remembers engagement eng-1") {
		t.Errorf("with one: %q", got)
	}
	if got := markerNote("eng-2"); strings.Contains(got, "now remembers") || !strings.Contains(got, `"eng-1"`) || !strings.Contains(got, "--engagement eng-2") {
		t.Errorf("with another's: %q", got)
	}
}
