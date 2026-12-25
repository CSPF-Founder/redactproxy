package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A command that only shows something creates no engagement, no file in
// one, and leaves the folder's marker alone.
func TestShowCommands_ChangeNothing(t *testing.T) {
	data := t.TempDir()
	t.Chdir(t.TempDir())
	if err := rulesAdd([]string{"--data-dir", data, "--engagement", "eng-014", "Acme Corp"}, false); err != nil {
		t.Fatal(err)
	}
	marker := func() string {
		b, _ := os.ReadFile(engagementMarkerFile)
		return strings.TrimSpace(string(b))
	}
	if marker() != "eng-014" {
		t.Fatalf("marker %q", marker())
	}
	commands := map[string]func([]string) error{"rules show": rulesShow, "rules validate": rulesValidate, "tokens show": tokensShow}
	for name, run := range commands {
		err := run([]string{"--data-dir", data, "--engagement", "eng-041"})
		if err == nil || !strings.Contains(err.Error(), `no engagement "eng-041"`) || !strings.Contains(err.Error(), "eng-014") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, run := range map[string]func([]string) error{"rules remove": rulesRemove, "tokens remove": tokensRemove} {
		if err := run([]string{"--data-dir", data, "--engagement", "eng-041", "x"}); err == nil || !strings.Contains(err.Error(), `no engagement "eng-041"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One that exists is shown, and stays another folder's.
	if err := rulesAdd([]string{"--data-dir", data, "--engagement", "eng-020", "Other"}, false); err != nil {
		t.Fatal(err)
	}
	for name, run := range commands {
		if err := run([]string{"--data-dir", data, "--engagement", "eng-014"}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if marker() != "eng-020" {
		t.Errorf("marker %q", marker())
	}
	if _, err := os.Stat(filepath.Join(data, "engagements", "eng-014", "tokens.db")); !os.IsNotExist(err) {
		t.Errorf("tokens show made a store: %v", err)
	}
	if got, _ := listExistingEngagements(data); strings.Join(got, " ") != "eng-014 eng-020" {
		t.Errorf("engagements %v", got)
	}
}
