package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func oldNoteTexts(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("testdata/old-notes/*.md")
	if err != nil || len(files) != len(oldNotes) {
		t.Fatalf("%d old notes for %d entries, %v", len(files), len(oldNotes), err)
	}
	out := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(data)
	}
	return out
}

func TestFindNote(t *testing.T) {
	const before, after = "# Engagement 0142\n\nBe brief.\n", "\nScope: web only.\n\n## More\ntext\n"
	for name, old := range oldNoteTexts(t) {
		if n := findNote(before + "\n" + old + after); n.state != noteOld || n.replaced() != before+"\n"+claudeMemorySnippet+after {
			t.Errorf("%s: state %d, or the rest changed:\n%s", name, n.state, n.replaced())
		}
		if n := findNote(old); n.state != noteOld || n.replaced() != claudeMemorySnippet {
			t.Errorf("%s alone: state %d", name, n.state)
		}
		edited := strings.Replace(old, "placeholders", "stand-ins", 1)
		if n := findNote(before + edited + "\n\n## More\ntext\n"); n.state != noteEdited || n.replaced() != before+claudeMemorySnippet+"\n\n## More\ntext\n" {
			t.Errorf("%s edited: state %d\n%s", name, n.state, n.replaced())
		}
	}
	if n := findNote(before + "\n" + claudeMemorySnippet + after); n.state != noteCurrent {
		t.Errorf("current: state %d", n.state)
	}
	for _, s := range []string{"", before, "see ## Redaction"} {
		if n := findNote(s); n.state != noteAbsent {
			t.Errorf("%q: state %d", s, n.state)
		}
	}
	if n := findNote("### " + claudeMemoryMarker + "\nx"); n.state != noteEdited || n.start >= 0 {
		t.Errorf("changed heading: %+v", n)
	}
}

func TestOfferMemoryNote_Existing(t *testing.T) {
	old := oldNoteTexts(t)["5a47bfa.md"]
	const before, after = "# Mine\r\nkeep  this \n", "\n## Later\n\tkeep\tthat\n\n\n"
	updated := before + claudeMemorySnippet + after
	for name, c := range map[string]struct{ file, answer, want string }{
		"old, Enter":     {before + old + after, "\n", updated},
		"old, no":        {before + old + after, "n\n", before + old + after},
		"edited, Enter":  {before + "\n" + old[:300] + "my own line\n" + old[300:] + after, "\n", ""},
		"edited, yes":    {before + old[:300] + "my own line\n" + old[300:] + after, "y\n", updated},
		"current":        {updated, "", updated},
		"no note, Enter": {before, "\n", before + "\n" + claudeMemorySnippet},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "AGENTS.md")
			if err := os.WriteFile(path, []byte(c.file), 0o640); err != nil {
				t.Fatal(err)
			}
			if !offerMemoryNote(reader(c.answer), dir, "AGENTS.md") {
				t.Error("reported no note")
			}
			want := c.want
			if want == "" {
				want = c.file
			}
			if got, _ := os.ReadFile(path); string(got) != want {
				t.Errorf("got\n%q\nwant\n%q", got, want)
			}
			if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
				t.Errorf("mode %v", info.Mode())
			}
		})
	}
}

func TestUpdateNoteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "CLAUDE.md")
	if err := updateNoteFile(reader(""), path); err == nil {
		t.Error("no file: no error")
	}
	if err := os.WriteFile(path, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateNoteFile(reader(""), path); err == nil {
		t.Error("no note: no error")
	}
	if err := os.WriteFile(path, []byte("mine\n\n"+oldNoteTexts(t)["268bd8f.md"]), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateNoteFile(reader(""), path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "mine\n\n"+claudeMemorySnippet {
		t.Errorf("got %q", got)
	}
}

// The note goes to the provider in the system prompt or a message: the
// proxy must see nothing in it to replace, or OpenCode would be refused.
func TestNoteHoldsNothingToRedact(t *testing.T) {
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	e := redact.New(store, redact.DefaultDetectors()...)
	for _, s := range []string{claudeMemorySnippet, promptReminderText} {
		if found, err := e.Find(s); err != nil || len(found) != 0 {
			t.Errorf("found %v, %v", found, err)
		}
		if out, err := e.Tokenize(s); err != nil || out != s {
			t.Errorf("changed to %q, %v", out, err)
		}
	}
	if strings.Contains(promptReminderText, "'") {
		t.Error("the hook puts the reminder between single quotes")
	}
}
