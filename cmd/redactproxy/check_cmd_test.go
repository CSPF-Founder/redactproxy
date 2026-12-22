package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

func TestCheckText(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	cfg := &rules.Config{Block: []rules.Entry{{Value: "Zorblax"}}}
	compiled, err := cfg.Compile()
	if err != nil {
		t.Fatal(err)
	}
	const text = "plain line\nhost 10.20.30.40 of Zorblax\n10.20.30.41 too\nend\n"
	var out, info strings.Builder
	if _, err := checkText(text, compiled, false, &out, &info); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); strings.Contains(s, "10.20.30") || strings.Contains(s, "Zorblax") || !strings.HasPrefix(s, "plain line\n") || !strings.HasSuffix(s, "end\n") {
		t.Errorf("out = %q", s)
	}
	if s := info.String(); !strings.Contains(s, "ip_network") || !strings.Contains(s, "custom_block") || strings.Contains(s, "Zorblax") {
		t.Errorf("info = %q", s)
	}
	out.Reset()
	if _, err := checkText(text, compiled, true, &out, &info); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); strings.Count(s, "\n") != 4 || !strings.Contains(s, "    2 - host 10.20.30.40 of Zorblax\n") || strings.Contains(s, "plain") {
		t.Errorf("diff = %q", s)
	}
	info.Reset()
	if _, err := checkText("nothing here", compiled, false, &out, &info); err != nil || !strings.Contains(info.String(), "Nothing would be replaced") {
		t.Errorf("info = %q, %v", info.String(), err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("temporary store left behind: %v", left)
	}
}

// An unknown engagement is an error, and nothing is created for it.
func TestCheckRules_CreatesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	data := t.TempDir()
	if _, err := checkRules("nosuch", data); err == nil {
		t.Error("unknown engagement accepted")
	}
	if _, err := checkRules("", data); err != nil {
		t.Errorf("folder without an engagement: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(data, "*")); len(left) != 0 {
		t.Errorf("created %v", left)
	}
	if _, err := os.Stat(engagementMarkerFile); err == nil {
		t.Error("marker written")
	}
}
