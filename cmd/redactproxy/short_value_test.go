package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

func blockCount(t *testing.T, path string) int {
	t.Helper()
	cfg, err := rules.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return len(cfg.Block)
}

func TestRulesBlock_ShortValue(t *testing.T) {
	t.Chdir(t.TempDir())
	data := t.TempDir()
	path := filepath.Join(data, "engagements", "e", "rules.json")
	r, w, err := os.Pipe() // no terminal
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	in := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = in; _ = r.Close() }()
	run := func(args ...string) error {
		return runRules(append([]string{args[0], "--engagement", "e", "--data-dir", data}, args[1:]...))
	}
	for _, v := range []string{"a", "ab", " x", "é"} {
		if err := run("block", v); err == nil || !strings.Contains(err.Error(), "--force") {
			t.Errorf("block %q: %v", v, err)
		}
	}
	if n := blockCount(t, path); n != 0 {
		t.Fatalf("%d entries added", n)
	}
	for _, args := range [][]string{{"block", "--force", "ab"}, {"block", "abc"}, {"block", "--regex", "^z$"}, {"allow", "yz"}} {
		if err := run(args...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	if n := blockCount(t, path); n != 3 {
		t.Errorf("%d entries, want 3", n)
	}
}

func TestPromptLines_ShortValue(t *testing.T) {
	var got []rules.Entry
	if n := promptLines(reader("Acme\nab\n\nxy\ny\nLast\n\n"), "Names:", "", false, &got); n != 3 || len(got) != 3 || got[0].Value != "Acme" || got[1].Value != "xy" || got[2].Value != "Last" {
		t.Errorf("%d: %+v", n, got)
	}
}
