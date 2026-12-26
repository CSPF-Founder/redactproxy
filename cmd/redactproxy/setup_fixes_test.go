package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

// wizardIn runs the wizard in dir with the given answers and returns what
// it printed. No test reaches a provider.
func wizardIn(t *testing.T, dir, answers string, args ...string) (string, error) {
	t.Helper()
	old := zaiKeyCheck
	zaiKeyCheck = func(string, *zaiPlan) error { return nil }
	defer func() { zaiKeyCheck = old }()
	t.Chdir(dir)
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, []byte(answers), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	stdin := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = stdin }()
	var werr error
	out := captureStdout(t, func() { werr = runWizard(args) })
	return out, werr
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWizard_NextStepNamesTheDataDir(t *testing.T) {
	data := filepath.Join(t.TempDir(), "my data")
	out, err := wizardIn(t, t.TempDir(), "acmebank\n\n\n", "--engagement", "e1", "--data-dir", data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `redactproxy --data-dir "`+data+`"`) {
		t.Errorf("the next step starts another engagement's proxy:\n%s", out)
	}
	out, err = wizardIn(t, t.TempDir(), "\n\n", "--engagement", "e1", "--data-dir", data, "--listen", "127.0.0.1:8899")
	if err != nil || !strings.Contains(out, "redactproxy --listen 127.0.0.1:8899 --data-dir ") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestConsole_FlagsAndSpaces(t *testing.T) {
	store, dir := openConsoleTestStore(t), t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	out := captureStdout(t, func() { handleConsoleLine(store, "e", "", rulesPath, "rules block --force NAME") })
	if cfg, err := rules.Load(rulesPath); err != nil || len(cfg.Block) != 0 || !strings.Contains(out, "--force") {
		t.Errorf("saved %+v, %v, said %q", cfg, err, out)
	}
	if _, err := store.GetOrCreateToken("Wayne Corp", "custom_block"); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"remove Wayne Corp", `remove "Wayne Corp"`} {
		if _, err := store.GetOrCreateToken("Wayne Corp", "custom_block"); err != nil {
			t.Fatal(err)
		}
		captureStdout(t, func() { handleConsoleLine(store, "e", "", rulesPath, line) })
		if _, ok := store.LookupToken("Wayne Corp"); ok {
			t.Errorf("%q removed nothing", line)
		}
	}
}

// An allow entry wins over a block entry, so a blocked name that is on the
// allow list would still be sent.
func TestWizard_NameOnTheAllowList(t *testing.T) {
	data, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(data, "engagements", "e1", "rules.json")
	write(t, path, `{"allow":[{"value":"Acmebank","regex":false}]}`)
	out, err := wizardIn(t, dir, "acmebank\nZorblax\n\n\n", "--engagement", "e1", "--data-dir", data)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := rules.FindEntry(cfg.Block, "acmebank"); found || !strings.Contains(out, `NOT added: "acmebank"`) || !strings.Contains(out, "rules remove") {
		t.Errorf("block %+v\n%s", cfg.Block, out)
	}
	if _, found := rules.FindEntry(cfg.Block, "Zorblax"); !found {
		t.Error("the other name was not added")
	}
}

// localhost and 127.0.0.1 are the same proxy.
func TestStartupChecks_Localhost(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write(t, ".claude/settings.local.json", `{"env":{"ANTHROPIC_BASE_URL":"http://localhost:8787"}}`)
	write(t, "opencode.json", `{"provider":{"anthropic":{"options":{"baseURL":"http://localhost:8787/v1"}}},"enabled_providers":["anthropic"],"model":"anthropic/x","small_model":"anthropic/x","share":"disabled","websearch":false}`)
	for _, addr := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		if !projectAlreadyConfiguredFor(addr) || !projectOpenCodeConfiguredFor(addr) || len(openCodeMessagesProviders(addr)) != 1 || !claudeSettingsThroughProxy(dir, addr) || !openCodeThroughProxy(dir, addr) {
			t.Errorf("%s: the folder is not seen as set up", addr)
		}
		if missing, _ := openCodeLockdownGaps(addr); len(missing) > 0 {
			t.Errorf("%s: %v", addr, missing)
		}
	}
	for _, addr := range []string{"127.0.0.1:8788", "192.168.1.5:8787"} {
		if projectAlreadyConfiguredFor(addr) || projectOpenCodeConfiguredFor(addr) {
			t.Errorf("%s: another proxy is taken for this one", addr)
		}
	}
}

func TestInsideFolder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	for path, want := range map[string]bool{
		"./data/engagements/e": true, "data": true, filepath.Join(dir, "x"): true, filepath.Join(link, "x"): true, ".": true,
		"../other": false, t.TempDir(): false, "/": false, "..data": true,
	} {
		if got := insideFolder(dir, path); got != want {
			t.Errorf("insideFolder(%q) = %v", path, got)
		}
	}
}

func TestWizard_BadNameChangesNothing(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, engagementMarkerFile), "eng-1\n")
	if _, err := wizardIn(t, dir, "", "--engagement", "acme.com", "--data-dir", t.TempDir()); err == nil {
		t.Fatal("a name with a dot was taken")
	}
	if got := read(t, filepath.Join(dir, engagementMarkerFile)); got != "eng-1\n" {
		t.Errorf("the folder now remembers %q", got)
	}
}

// A settings file that is a link, into a dotfiles folder say, stays one.
func TestWizard_KeepsLinks(t *testing.T) {
	dir, real := t.TempDir(), t.TempDir()
	write(t, filepath.Join(real, "settings.json"), `{"env":{"KEEP":"1"}}`)
	write(t, filepath.Join(real, "opencode.json"), `{"theme":"x"}`)
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	claude, open := filepath.Join(dir, ".claude", "settings.local.json"), filepath.Join(dir, "opencode.json")
	if err := errors.Join(os.Symlink(filepath.Join(real, "settings.json"), claude), os.Symlink(filepath.Join(real, "opencode.json"), open)); err != nil {
		t.Skip(err)
	}
	// Both agents, z.ai, Chat Completions, coding plan.
	out, err := wizardIn(t, dir, "\n\n3\n\n\n\n\n\n2\n1\n1\nkey-1\n"+strings.Repeat("y\n", 12), "--engagement", "e", "--data-dir", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{claude, open} {
		if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no link any more: %v, %v\n%s", link, info, err, out)
		}
	}
	if !strings.Contains(read(t, filepath.Join(real, "settings.json")), "ANTHROPIC_BASE_URL") || !strings.Contains(read(t, filepath.Join(real, "opencode.json")), "enabled_providers") {
		t.Errorf("the files behind the links were not updated\n%s", out)
	}
}

func TestWizard_ListenNeedsAHost(t *testing.T) {
	dir := t.TempDir()
	if out, err := wizardIn(t, dir, "\n\n", "--engagement", "e", "--data-dir", t.TempDir(), "--listen", ":8787"); err == nil || !strings.Contains(err.Error(), "127.0.0.1:8787") {
		t.Errorf("%v\n%s", err, out)
	}
}

// Claude Code takes a number, and several words for yes, in "env".
func TestStartupChecks_EnvValues(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	base := `"disableRemoteControl":true,"skipWebFetchPreflight":true,"permissions":{"deny":["` + strings.Join(toolDenyRules, `","`) + `"]}`
	write(t, ".claude/settings.local.json", `{`+base+`,"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787","MAX_THINKING_TOKENS":8000,"DISABLE_TELEMETRY":"true","DISABLE_ERROR_REPORTING":1,
		"DISABLE_FEEDBACK_COMMAND":true,"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY":"yes","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1"}}`)
	if missing := missingSecuritySettings(); len(missing) > 0 {
		t.Errorf("reported missing: %v", missing)
	}
	if !projectAlreadyConfiguredFor("127.0.0.1:8787") {
		t.Error("not seen as set up")
	}
	write(t, ".claude/settings.local.json", `{`+base+`,"env":{"DISABLE_TELEMETRY":"0","DISABLE_ERROR_REPORTING":"false"}}`)
	if missing := missingSecuritySettings(); len(missing) != len(quietEnvDefaults) {
		t.Errorf("reported missing: %v", missing)
	}
}

// Told to run the wizard again, one has to reach the same engagement and
// the same proxy.
func TestWizard_RerunNamesTheOptions(t *testing.T) {
	data := filepath.Join(t.TempDir(), "my data")
	options := []string{"--engagement", "e1", "--data-dir", data, "--listen", "127.0.0.1:8899"}
	want := "`redactproxy wizard --listen 127.0.0.1:8899 --data-dir \"" + data + "\"`"
	dir := t.TempDir()
	out, err := wizardIn(t, dir, upTo("2")+"1\n\n"+yes, options...)
	if err != nil || !strings.Contains(out, "rerun "+want) {
		t.Errorf("no key yet: %v\n%s", err, out)
	}
	// Both other messages that say it: an agent left on the old provider,
	// and settings the user has to change by hand.
	if out, err = wizardIn(t, dir, upTo("1")+"2\n1\n1\nkey-1\n"+yes, options...); err != nil || !strings.Contains(out, "NOT switched") || !strings.Contains(out, "Run "+want+" again") {
		t.Errorf("not switched: %v\n%s", err, out)
	}
	if out, err = wizardIn(t, dir, upTo("2")+"3\nhttps://llm.acmebank.com\n"+yes, options...); err != nil || !strings.Contains(out, "run "+want+" again") {
		t.Errorf("not switched yet: %v\n%s", err, out)
	}
	if out, err = wizardIn(t, t.TempDir(), upTo("2")+"1\n\n"+yes, "--engagement", "e1", "--data-dir", data); err != nil || !strings.Contains(out, "rerun `redactproxy wizard --data-dir \"") {
		t.Errorf("the usual address: %v\n%s", err, out)
	}
}
