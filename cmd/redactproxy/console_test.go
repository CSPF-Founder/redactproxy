package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// captureStdout redirects os.Stdout for the duration of fn and returns
// everything written to it.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func openConsoleTestStore(t *testing.T) *tokenstore.Store {
	t.Helper()
	dir := t.TempDir()
	s, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestHandleConsoleLine_ShowAndRemove is the core regression test for
// this feature: the interactive console operates on the SAME in-process
// Store a running proxy already has open, so "remove" here must
// actually delete from that live store (no second bbolt.Open, no lock
// contention), exactly what lets an operator fix a false positive
// without stopping (and dropping) a live Claude Code session.
func TestHandleConsoleLine_ShowAndRemove(t *testing.T) {
	store := openConsoleTestStore(t)
	if _, err := store.GetOrCreateToken("widgetcorp-fixture.com", tokenstore.EntityDomain); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "show")
	})
	if !strings.Contains(out, "widgetcorp-fixture.com") {
		t.Fatalf("expected the minted entry in \"show\" output, got: %s", out)
	}

	captureStdout(t, func() {
		handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "remove widgetcorp-fixture.com")
	})

	if _, ok := store.LookupToken("widgetcorp-fixture.com"); ok {
		t.Fatal("expected \"remove\" to delete the entry from the SAME live store instance")
	}
}

func TestHandleConsoleLine_RemoveWrongArgCountPrintsUsageNotCrash(t *testing.T) {
	store := openConsoleTestStore(t)
	out := captureStdout(t, func() {
		handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "remove")
	})
	if !strings.Contains(out, "usage:") {
		t.Errorf("expected a usage hint for \"remove\" with no argument, got: %s", out)
	}
}

func TestHandleConsoleLine_UnknownCommandPrintsHint(t *testing.T) {
	store := openConsoleTestStore(t)
	out := captureStdout(t, func() {
		handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "bogus")
	})
	if !strings.Contains(out, "unknown command") {
		t.Errorf("expected an unknown-command hint, got: %s", out)
	}
}

func TestHandleConsoleLine_Help(t *testing.T) {
	store := openConsoleTestStore(t)
	out := captureStdout(t, func() {
		handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "help")
	})
	if !strings.Contains(out, "show") || !strings.Contains(out, "remove") {
		t.Errorf("expected help text to mention show and remove, got: %s", out)
	}
}

func TestHandleConsoleLine_RemoveUnknownValueReportsErrorNotCrash(t *testing.T) {
	store := openConsoleTestStore(t)
	// Errors from removeToken go to stderr via handleConsoleLine, not
	// stdout; this test's only real requirement is that an unknown
	// value doesn't panic the console goroutine (which would silently
	// kill background command handling for the rest of the session).
	handleConsoleLine(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json", "remove never-seen.example.com")
}

// TestStdinIsTerminal_FalseForAPipe pins the underlying check
// stdinIsTerminal relies on: a pipe is never a char device, so this
// must report false. (go test's OWN stdin can itself be a char device
// depending on how the test binary was launched, confirmed true in
// this sandbox, so TestStartConsole_NonTerminalStdinReturnsImmediately
// below stubs os.Stdin explicitly rather than relying on the ambient
// environment.)
func TestStdinIsTerminal_FalseForAPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig }()

	if stdinIsTerminal() {
		t.Fatal("expected a pipe to never report as a terminal")
	}
}

// TestStartConsole_NonTerminalStdinReturnsImmediately confirms the
// console doesn't activate (and doesn't block) when stdin isn't a real
// terminal, the case for any nohup/systemd/background launch of the
// real binary, where there's no operator there to type into it.
// os.Stdin is explicitly stubbed to a pipe here rather than relying on
// go test's own (environment-dependent) stdin.
func TestStartConsole_NonTerminalStdinReturnsImmediately(t *testing.T) {
	store := openConsoleTestStore(t)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig }()

	out := captureStdout(t, func() {
		startConsole(store, "xyz-example-corp", "/fake/tokens.db", "/fake/rules.json")
	})
	if out != "" {
		t.Fatalf("expected no console banner when stdin isn't a terminal, got: %s", out)
	}
}

// scriptedReader returns each step's data and error in turn, then EOF.
type scriptedReader struct {
	steps []readStep
}

type readStep struct {
	data string
	err  error
}

func (s *scriptedReader) Read(p []byte) (int, error) {
	if len(s.steps) == 0 {
		return 0, io.EOF
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	return copy(p, st.data), st.err
}

// TestConsoleLoop_WaitsInBackgroundAndKeepsReadingAfterFg covers a proxy
// started with `&`: while it is a background job a terminal read fails
// (EIO, with SIGTTIN ignored), and the console must wait rather than
// give up, then read normally once brought to the foreground. A line
// typed across the failed read must arrive whole.
func TestConsoleLoop_WaitsInBackgroundAndKeepsReadingAfterFg(t *testing.T) {
	eio := errors.New("read /dev/stdin: input/output error")
	r := &scriptedReader{steps: []readStep{
		{data: "sh", err: eio},
		{data: "ow\nhelp\n"},
	}}
	// Foreground answers: first wait check true (the read is attempted),
	// then false after the EIO (so it is treated as background), then
	// false once more in the wait loop, then true from then on.
	answers := []bool{true, false, false}
	foreground := func() bool {
		if len(answers) == 0 {
			return true
		}
		a := answers[0]
		answers = answers[1:]
		return a
	}
	var got []string
	done := make(chan struct{})
	go func() {
		consoleLoop(r, foreground, time.Millisecond, func(line string) { got = append(got, line) })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("consoleLoop did not return at end of input")
	}
	if want := []string{"show", "help"}; !slices.Equal(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

// TestConsoleLoop_ForegroundReadErrorEnds confirms a read error while in
// the foreground is not mistaken for a background one and retried
// forever.
func TestConsoleLoop_ForegroundReadErrorEnds(t *testing.T) {
	r := &scriptedReader{steps: []readStep{{err: errors.New("boom")}, {data: "show\n"}}}
	var got []string
	consoleLoop(r, func() bool { return true }, time.Millisecond, func(line string) { got = append(got, line) })
	if len(got) != 0 {
		t.Fatalf("expected no lines after a foreground read error, got %q", got)
	}
}

// TestConsoleLoop_HandlesUnterminatedLastLine keeps the old scanner's
// behaviour of running a final line typed before Ctrl-D.
func TestConsoleLoop_HandlesUnterminatedLastLine(t *testing.T) {
	var got []string
	consoleLoop(strings.NewReader("\n  \nshow"), func() bool { return true }, time.Millisecond, func(line string) { got = append(got, line) })
	if want := []string{"show"}; !slices.Equal(got, want) {
		t.Fatalf("lines = %q, want %q", got, want)
	}
}

// TestConsoleRules_FlagIsRefusedNotSavedAsText: the console's block and
// allow take no flags, and "rules block --regex Foo" used to save the
// literal text "--regex Foo". A value merely starting with "-", such as
// Claude Code's project folder name, is still accepted.
func TestConsoleRules_FlagIsRefusedNotSavedAsText(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	for _, line := range [][]string{
		{"block", "--regex", "Foo"},
		{"block", "--domain", "xyz.internal"},
		{"block", "--label", "name", "Maria Quill"},
		{"allow", "-note=x", "y"},
		{"block", "--regex=Foo"},
		{"block", "Foo", "--regex"},
		{"block", "Foo2", "--note", "why"},
		{"block", "--engagement", "other", "Bar"},
		{"block", "--data-dir", "/tmp", "Qux"},
		{"block", "--Regex", "Baz"},
		{"allow", "--", "--note", "y"},
	} {
		out := captureStdout(t, func() { handleRulesConsoleLine("eng", rulesPath, line) })
		if !strings.Contains(out, "takes no flags") {
			t.Errorf("%q: expected a refusal, got %q", line, out)
		}
	}
	if _, err := os.Stat(rulesPath); err == nil {
		cfg := loadRulesTestConfig(t, rulesPath)
		if len(cfg.Block)+len(cfg.Allow) != 0 {
			t.Fatalf("nothing should be saved, got block %+v allow %+v", cfg.Block, cfg.Allow)
		}
	}
	captureStdout(t, func() { handleRulesConsoleLine("eng", rulesPath, []string{"block", "Xyz", "-", "Corp"}) })
	captureStdout(t, func() { handleRulesConsoleLine("eng", rulesPath, []string{"block", "-home-you-clients-xyzcorp"}) })
	if cfg := loadRulesTestConfig(t, rulesPath); len(cfg.Block) != 2 || cfg.Block[0].Value != "Xyz - Corp" || cfg.Block[1].Value != "-home-you-clients-xyzcorp" {
		t.Fatalf("a value starting with - should be saved, got %+v", cfg.Block)
	}
}

// TestConsoleRules_QuotesStrippedAndDashesKept: quotes typed from habit
// were saved as part of the value, and " -- " inside a value was refused.
func TestConsoleRules_QuotesStrippedAndDashesKept(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	for _, line := range [][]string{
		{"block", `"Acme`, `Corp"`},
		{"block", "'Globex'"},
		{"block", "Wayne", "--", "Enterprises"},
		{"block", `"`}, // one character: refused, see isShortValue
		{"block", `5"x`},
	} {
		captureStdout(t, func() { handleRulesConsoleLine("eng", rulesPath, line) })
	}
	cfg := loadRulesTestConfig(t, rulesPath)
	var got []string
	for _, b := range cfg.Block {
		got = append(got, b.Value)
	}
	want := []string{"Acme Corp", "Globex", "Wayne -- Enterprises", `5"x`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("saved %q, want %q", got, want)
	}
}
