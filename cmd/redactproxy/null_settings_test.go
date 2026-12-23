package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A settings file holding just "null" is valid JSON but no object; the
// wizard leaves it alone.
func TestWizard_NullSettingsFilesLeftUntouched(t *testing.T) {
	dir := t.TempDir()
	oc := filepath.Join(dir, "opencode.json")
	cc := filepath.Join(dir, ".claude", "settings.local.json")
	if err := os.MkdirAll(filepath.Dir(cc), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{oc, cc} {
		if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	yes := func() *bufio.Reader { return bufio.NewReader(strings.NewReader("y\ny\ny\n")) }
	if wrote, _ := offerOpenCodeClaudeSettings(yes(), dir, "127.0.0.1:18990", "k"); wrote {
		t.Error("opencode.json reported as written")
	}
	if offerProjectSettingsAt(yes(), dir, "127.0.0.1:18990", "", "", nil, nil) {
		t.Error("settings.local.json reported as written")
	}
	if err := addPromptReminderHook(cc); err == nil {
		t.Error("addPromptReminderHook accepted null")
	}
	for _, p := range []string{oc, cc} {
		if b, _ := os.ReadFile(p); string(b) != "null" {
			t.Errorf("%s changed to %q", p, b)
		}
	}
}
