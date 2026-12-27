package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMain keeps every test in this package off the network: the wizard
// checks a typed z.ai key with a live request, and tests type fake keys.
// A test of the check itself calls checkZAIKey directly, against a local
// server.
func TestMain(m *testing.M) {
	zaiKeyCheck = func(string, *zaiPlan) error { return nil }
	os.Exit(m.Run())
}

func reader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func TestOfferClientChoice(t *testing.T) {
	cases := map[string]clientChoice{
		"\n": clientClaudeCode, "1\n": clientClaudeCode, "2\n": clientOpenCode,
		"3\n": clientBoth, "4\n": clientOther, "9\n": clientClaudeCode,
	}
	for in, want := range cases {
		if got := offerClientChoice(reader(in)); got != want {
			t.Errorf("input %q: got %v, want %v", in, got, want)
		}
	}
	if !clientBoth.claudeCode() || !clientBoth.openCode() || clientOther.claudeCode() || clientOther.openCode() {
		t.Error("Both must cover both clients and Other neither")
	}
}

// stubKeyCheck records the key checks made during one test.
func stubKeyCheck(t *testing.T) *[]*zaiPlan {
	t.Helper()
	var calls []*zaiPlan
	orig := zaiKeyCheck
	zaiKeyCheck = func(_ string, p *zaiPlan) error { calls = append(calls, p); return nil }
	t.Cleanup(func() { zaiKeyCheck = orig })
	return &calls
}

func TestOfferZAISettings_PerClient(t *testing.T) {
	t.Run("Claude Code: no plan question, key checked on the Anthropic endpoint", func(t *testing.T) {
		calls := stubKeyCheck(t)
		up, env, _, plan := offerZAISettings(reader("key-1\n"), clientClaudeCode)
		if up != "https://api.z.ai" || plan != nil || env["ANTHROPIC_AUTH_TOKEN"] != "key-1" {
			t.Fatalf("got upstream %q plan %v env %v", up, plan, env)
		}
		if len(*calls) != 1 || (*calls)[0] != nil {
			t.Fatalf("expected one Anthropic-endpoint check, got %v", *calls)
		}
	})
	t.Run("OpenCode: API then plan asked, no key asked, no Claude env", func(t *testing.T) {
		calls := stubKeyCheck(t)
		up, env, remove, plan := offerZAISettings(reader("\n2\n"), clientOpenCode)
		if up != zaiUpstreamURL || env != nil || remove != nil || plan == nil || plan.coding || plan.messages {
			t.Fatalf("got upstream %q env %v remove %v plan %+v", up, env, remove, plan)
		}
		if len(*calls) != 0 {
			t.Fatal("no key was typed, so none may be checked")
		}
	})
	t.Run("Both: plan then key, checked on the plan's endpoint", func(t *testing.T) {
		calls := stubKeyCheck(t)
		_, env, _, plan := offerZAISettings(reader("\n\nkey-2\n"), clientBoth)
		if plan == nil || !plan.coding || plan.messages || plan.key != "key-2" || env["ANTHROPIC_AUTH_TOKEN"] != "key-2" {
			t.Fatalf("got plan %+v env %v", plan, env)
		}
		if len(*calls) != 1 || (*calls)[0] == nil || !(*calls)[0].coding {
			t.Fatalf("expected one Coding Plan endpoint check, got %v", *calls)
		}
	})
	t.Run("Both with the Messages API: key kind still asked, Anthropic check", func(t *testing.T) {
		calls := stubKeyCheck(t)
		_, env, _, plan := offerZAISettings(reader("2\n\nkey-3\n"), clientBoth)
		if plan == nil || !plan.messages || plan.key != "key-3" || env["ANTHROPIC_AUTH_TOKEN"] != "key-3" {
			t.Fatalf("got plan %+v env %v", plan, env)
		}
		if len(*calls) != 1 || (*calls)[0] == nil || !(*calls)[0].messages {
			t.Fatalf("expected one check with the Messages plan, got %v", *calls)
		}
	})
	t.Run("OpenCode only: key asked and kept for opencode.json", func(t *testing.T) {
		calls := stubKeyCheck(t)
		_, env, _, plan := offerZAISettings(reader("\n\nkey-4\n"), clientOpenCode)
		if plan == nil || plan.key != "key-4" || env != nil {
			t.Fatalf("got plan %+v env %v", plan, env)
		}
		if len(*calls) != 1 {
			t.Fatalf("expected the key to be checked once, got %v", *calls)
		}
	})
	t.Run("Other: key kind asked, no API question", func(t *testing.T) {
		stubKeyCheck(t)
		_, _, _, plan := offerZAISettings(reader("2\n"), clientOther)
		if plan == nil || plan.coding || plan.messages {
			t.Fatalf("got plan %+v", plan)
		}
	})
}

func TestOfferProviderSettingsFor_ManualWithoutClaudeAsksOnlyTheURL(t *testing.T) {
	up, env, remove, plan := offerProviderSettingsFor(reader("3\nnot a url\nhttps://llm.example.com/v1/\n"), "", clientOpenCode)
	if up != "https://llm.example.com/v1" || env != nil || remove != nil || plan != nil {
		t.Fatalf("got upstream %q env %v remove %v plan %v", up, env, remove, plan)
	}
}

func TestCheckZAIKey(t *testing.T) {
	var gotPath, gotAuth string
	status, body := http.StatusOK, `{}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	orig := zaiAPIBase
	zaiAPIBase = srv.URL
	defer func() { zaiAPIBase = orig }()

	if err := checkZAIKey("k", &zaiPlan{coding: true}); err != nil || gotPath != "/api/coding/paas/v4/chat/completions" || gotAuth != "Bearer k" {
		t.Fatalf("coding: err %v path %q auth %q", err, gotPath, gotAuth)
	}
	if err := checkZAIKey("k", &zaiPlan{}); err != nil || gotPath != "/api/paas/v4/chat/completions" {
		t.Fatalf("general: err %v path %q", err, gotPath)
	}
	if err := checkZAIKey("k", nil); err != nil || gotPath != "/api/anthropic/v1/messages" {
		t.Fatalf("anthropic: err %v path %q", err, gotPath)
	}
	if err := checkZAIKey("k", &zaiPlan{messages: true}); err != nil || gotPath != "/api/anthropic/v1/messages" {
		t.Fatalf("messages: err %v path %q", err, gotPath)
	}
	status, body = http.StatusTooManyRequests, `{"error":{"code":"1113","message":"Insufficient balance"}}`
	err := checkZAIKey("k", &zaiPlan{coding: true})
	if err == nil || !strings.Contains(err.Error(), "1113") || !strings.Contains(err.Error(), "Insufficient balance") {
		t.Fatalf("expected the z.ai error code and message, got %v", err)
	}
	status, body = http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"token expired or incorrect"}}`
	err = checkZAIKey("k", nil)
	if err == nil || strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("expected the Anthropic-format message without an empty code, got %v", err)
	}
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestOfferOpenCodeSettings_NewFile(t *testing.T) {
	dir := t.TempDir()
	if wrote, keySaved := offerOpenCodeSettings(reader("\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote || keySaved {
		t.Fatalf("wrote %v keySaved %v: expected a file without a key", wrote, keySaved)
	}
	cfg := readJSON(t, filepath.Join(dir, "opencode.json"))
	p := cfg["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)["options"].(map[string]any)
	if p["baseURL"] != "http://127.0.0.1:8787/api/coding/paas/v4" {
		t.Errorf("baseURL = %v", p["baseURL"])
	}
	if cfg["model"] != "zai-coding-plan/glm-5.4" || cfg["small_model"] != "zai-coding-plan/glm-5.3-flash" {
		t.Errorf("models = %v, %v", cfg["model"], cfg["small_model"])
	}
	if cfg["share"] != "disabled" {
		t.Errorf("share = %v", cfg["share"])
	}
	if ep, _ := cfg["enabled_providers"].([]any); len(ep) != 1 || ep[0] != "zai-coding-plan" {
		t.Errorf("enabled_providers = %v", cfg["enabled_providers"])
	}
}

func TestOfferOpenCodeSettings_MessagesAPI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	// Switching from Chat Completions keeps OpenCode's own provider id, so
	// a key saved with \`opencode auth login\` still applies; an entry an
	// earlier version wrote under its own id goes.
	existing := `{"theme":"dark","provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4","timeout":5}},"zai-anthropic":{"options":{}}}}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if wrote, _ := offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true, messages: true}); !wrote {
		t.Fatal("expected the file to be written")
	}
	cfg := readJSON(t, path)
	providers := cfg["provider"].(map[string]any)
	if len(providers) != 1 {
		t.Fatalf("expected only the z.ai provider, got %v", providers)
	}
	entry := providers["zai-coding-plan"].(map[string]any)
	opts := entry["options"].(map[string]any)
	if entry["npm"] != "@ai-sdk/anthropic" || opts["baseURL"] != "http://127.0.0.1:8787/api/anthropic/v1" || opts["timeout"] != float64(5) {
		t.Errorf("entry = %v", entry)
	}
	if cfg["model"] != "zai-coding-plan/glm-5.4" || cfg["small_model"] != "zai-coding-plan/glm-5.3-flash" || cfg["theme"] != "dark" {
		t.Errorf("cfg = %v", cfg)
	}

	// Back to Chat Completions: the SDK override goes.
	if wrote, _ := offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote {
		t.Fatal("expected the switch back to be written")
	}
	entry = readJSON(t, path)["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)
	if _, ok := entry["npm"]; ok || entry["options"].(map[string]any)["baseURL"] != "http://127.0.0.1:8787/api/coding/paas/v4" {
		t.Errorf("entry = %v", entry)
	}
}

// The typed key is written into the provider's options and the file is
// private; a blank answer on a later run keeps it.
func TestOfferOpenCodeSettings_Key(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	if wrote, keySaved := offerOpenCodeSettings(reader("\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true, key: "k-2"}); !wrote || !keySaved {
		t.Fatal("expected the file to be written")
	}
	key := func() any {
		return readJSON(t, path)["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)["options"].(map[string]any)["apiKey"]
	}
	if key() != "k-2" {
		t.Fatalf("apiKey = %v", key())
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v", fi.Mode(), err)
	}
	if wrote, keySaved := offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote || !keySaved {
		t.Fatal("expected the rerun to be written")
	}
	if key() != "k-2" {
		t.Fatalf("a blank key must keep the saved one, got %v", key())
	}
}

func TestOfferOpenCodeSettings_MergeKeepsOtherSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	existing := `{"theme":"dark","provider":{"zai-coding-plan":{"options":{"baseURL":"https://api.z.ai/api/coding/paas/v4","timeout":5},"models":{"glm-5.4":{"limit":{"context":40000}}}}}}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	// Switching to pay-as-you-go: the coding-plan entry must go, the
	// rest of the file must stay.
	if wrote, _ := offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:9000", zaiPlan{}); !wrote {
		t.Fatal("expected the merge to be written")
	}
	cfg := readJSON(t, path)
	if cfg["theme"] != "dark" {
		t.Error("an unrelated setting was lost")
	}
	providers := cfg["provider"].(map[string]any)
	if _, ok := providers["zai-coding-plan"]; ok {
		t.Error("the other z.ai provider entry should have been removed")
	}
	if got := providers["zai"].(map[string]any)["options"].(map[string]any)["baseURL"]; got != "http://127.0.0.1:9000/api/paas/v4" {
		t.Errorf("baseURL = %v", got)
	}

	// Same plan again keeps that provider's other options and models.
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:9000", zaiPlan{coding: true})
	entry := readJSON(t, path)["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)
	if entry["options"].(map[string]any)["timeout"] != float64(5) || entry["models"] == nil {
		t.Errorf("provider options or models lost: %v", entry)
	}
}

func TestOfferOpenCodeSettings_LeavesNonJSONAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	content := "{\n  // a comment\n  \"theme\": \"dark\"\n}\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); wrote {
		t.Fatal("a file with comments must not be rewritten")
	}
	if data, _ := os.ReadFile(path); string(data) != content {
		t.Fatal("the file was changed")
	}

	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "opencode.jsonc"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir2, "127.0.0.1:8787", zaiPlan{coding: true}); wrote {
		t.Fatal("with an opencode.jsonc present nothing may be written")
	}
	if _, err := os.Stat(filepath.Join(dir2, "opencode.json")); err == nil {
		t.Fatal("an opencode.json was created beside opencode.jsonc")
	}
}

func TestMigrateLegacyZAIClaudeBaseURL(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".claude", "settings.local.json")
	if err := os.WriteFile(path, []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787","X":"1"},"other":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	migrateLegacyZAIClaudeBaseURL(dir, "127.0.0.1:8787")
	cfg := readJSON(t, path)
	env := cfg["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8787/api/anthropic" || env["X"] != "1" || cfg["other"] != true {
		t.Fatalf("got %v", cfg)
	}
	// A base URL that is not the old bare form is left alone.
	if err := os.WriteFile(path, []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:1111"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	migrateLegacyZAIClaudeBaseURL(dir, "127.0.0.1:8787")
	if got := readJSON(t, path)["env"].(map[string]any)["ANTHROPIC_BASE_URL"]; got != "http://127.0.0.1:1111" {
		t.Fatalf("changed an unrelated base URL to %v", got)
	}
}

func TestOfferProjectSettingsAt_AddsBasePath(t *testing.T) {
	cwd := t.TempDir()
	if !offerProjectSettingsAt(reader("y\n"), cwd, "127.0.0.1:8787", zaiAnthropicPath, filepath.Join(t.TempDir(), "debug.log"), nil, nil) {
		t.Fatal("expected settings to be written")
	}
	env := readJSON(t, filepath.Join(cwd, ".claude", "settings.local.json"))["env"].(map[string]any)
	if env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8787/api/anthropic" {
		t.Fatalf("ANTHROPIC_BASE_URL = %v", env["ANTHROPIC_BASE_URL"])
	}
}

// An existing settings.local.json that others can read is replaced by a
// private one, since the z.ai key is written into it.
func TestOfferProjectSettingsAt_TightensMode(t *testing.T) {
	cwd := t.TempDir()
	path := filepath.Join(cwd, ".claude", "settings.local.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"permissions":{}}`), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"ANTHROPIC_AUTH_TOKEN": "k-1"}
	if !offerProjectSettingsAt(reader("y\n"), cwd, "127.0.0.1:8787", zaiAnthropicPath, filepath.Join(t.TempDir(), "debug.log"), env, nil) {
		t.Fatal("expected settings to be written")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 600", info.Mode().Perm())
	}
}

// The startup check of opencode.json: what the wizard writes passes; a
// folder that shares, enables another provider, or uses one for a model
// is flagged; web search on is reported separately.
func TestOpenCodeLockdownGaps(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote {
		t.Fatal("expected the file to be written")
	}
	if missing, ws := openCodeLockdownGaps("127.0.0.1:8787"); len(missing) != 0 || ws {
		t.Fatalf("wizard output flagged: %v, websearch %v", missing, ws)
	}
	write := func(s string) {
		if err := os.WriteFile("opencode.json", []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4"}}},
		"enabled_providers":["zai-coding-plan","anthropic"],"model":"anthropic/claude","small_model":"zai-coding-plan/glm-5.3-flash"}`)
	missing, ws := openCodeLockdownGaps("127.0.0.1:8787")
	got := strings.Join(missing, "\n")
	if len(missing) != 3 || !strings.Contains(got, `"share"`) || !strings.Contains(got, `"enabled_providers": ["zai-coding-plan"]`) || !strings.Contains(got, `"model"`) || !ws {
		t.Fatalf("missing %v websearch %v", missing, ws)
	}
}

func TestStartupBannerChecks(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(".claude", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".claude/settings.local.json", []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787/api/anthropic"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !projectAlreadyConfiguredFor("127.0.0.1:8787") {
		t.Error("a base URL with a path below this proxy counts as configured")
	}
	if projectAlreadyConfiguredFor("127.0.0.1:878") {
		t.Error("a different port that shares a prefix must not count")
	}
	if projectOpenCodeConfiguredFor("127.0.0.1:8787") {
		t.Error("no opencode.json yet")
	}
	if err := os.WriteFile("opencode.json", []byte(`{"provider":{"zai":{"options":{"baseURL":"http://127.0.0.1:8787/api/paas/v4"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !projectOpenCodeConfiguredFor("127.0.0.1:8787") || projectOpenCodeConfiguredFor("127.0.0.1:9") {
		t.Error("opencode.json base URL not matched correctly")
	}
	if claudeBasePathFor("https://api.z.ai") != "/api/anthropic" || claudeBasePathFor("https://api.z.ai/api/anthropic") != "" || claudeBasePathFor("https://api.anthropic.com") != "" {
		t.Error("claudeBasePathFor")
	}
}

// Switching OpenCode between z.ai APIs keeps its key, switching key kind
// does not carry it over, and with no key in opencode.json the Claude
// Code key is used.
func TestOfferOpenCodeSettings_KeyAcrossSwitches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true, key: "k-old"}); !wrote {
		t.Fatal("expected the file to be written")
	}
	// A switch to the Messages API keeps the provider, so its key.
	if wrote, keySaved := offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true, messages: true}); !wrote || !keySaved {
		t.Fatalf("wrote %v keySaved %v", wrote, keySaved)
	}
	opts := readJSON(t, path)["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)["options"].(map[string]any)
	if opts["apiKey"] != "k-old" {
		t.Fatalf("expected the key kept, got %v", opts["apiKey"])
	}
	// A switch to the other key kind does not take the Coding Plan key to
	// the standard endpoint, where it would be billed off the plan.
	var keySaved bool
	out := captureStdout(t, func() {
		_, keySaved = offerOpenCodeSettings(reader("y\n"), dir, "127.0.0.1:8787", zaiPlan{})
	})
	opts = readJSON(t, path)["provider"].(map[string]any)["zai"].(map[string]any)["options"].(map[string]any)
	if keySaved || opts["apiKey"] != nil || !strings.Contains(out, "was not reused") {
		t.Fatalf("keySaved %v apiKey %v, output: %s", keySaved, opts["apiKey"], out)
	}

	dir2 := t.TempDir()
	if _, keySaved := offerOpenCodeSettings(reader("\n"), dir2, "127.0.0.1:8787", zaiPlan{coding: true, claudeKey: "k-claude"}); !keySaved {
		t.Fatal("expected the Claude Code key to be used")
	}
	opts = readJSON(t, filepath.Join(dir2, "opencode.json"))["provider"].(map[string]any)["zai-coding-plan"].(map[string]any)["options"].(map[string]any)
	if opts["apiKey"] != "k-claude" {
		t.Fatalf("apiKey = %v", opts["apiKey"])
	}
}

func TestOpenCodeFits(t *testing.T) {
	const addr, manual = "127.0.0.1:8787", "https://llm.acmebank.com"
	for _, tt := range []struct {
		config           string
		claude, zai, own bool
	}{
		{`{}`, true, true, true},
		{`{"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}}}`, true, false, false},
		{`{"provider":{"zai":{"options":{"baseURL":"http://127.0.0.1:8787/api/paas/v4"}}}}`, false, true, false},
		{`{"provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4"}}}}`, false, true, false},
		{`{"provider":{"acme":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}}}`, false, false, true},
		{`{"provider":{"zai":{"options":{"baseURL":"http://127.0.0.1:9999/api/paas/v4"}}}}`, true, true, true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "opencode.json"), []byte(tt.config), 0o600); err != nil {
			t.Fatal(err)
		}
		for upstream, want := range map[string]bool{"": tt.claude, zaiUpstreamURL: tt.zai, manual: tt.own} {
			if got := openCodeFits(nil, dir, addr, upstream); got != want {
				t.Errorf("%s fits %q: %v", tt.config, upstream, got)
			}
		}
	}
}

// Web search is off unless allowed, and allowing it on a rerun removes
// the switch the wizard wrote.
func TestOfferOpenCodeSettings_WebSearch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	if wrote, _ := offerOpenCodeSettings(reader("\n\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote {
		t.Fatal("expected the file to be written")
	}
	if v, ok := readJSON(t, path)["websearch"]; !ok || v != false {
		t.Fatalf("websearch = %v, %v; want false by default", v, ok)
	}
	if wrote, _ := offerOpenCodeSettings(reader("y\ny\ny\n"), dir, "127.0.0.1:8787", zaiPlan{coding: true}); !wrote {
		t.Fatal("expected the rerun to be written")
	}
	if v, ok := readJSON(t, path)["websearch"]; ok {
		t.Fatalf("websearch = %v; want it removed once allowed", v)
	}
}

func TestStripJSONC(t *testing.T) {
	in := `{
  // a comment with "quotes" and a comma,
  "share": "disabled", /* block
  comment */ "url": "http://x//y/*z*/",
  "s": "a \" // not a comment",
  "list": ["a", "b", // trailing after comment
  ],
}`
	var got map[string]any
	if err := json.Unmarshal(stripJSONC([]byte(in)), &got); err != nil {
		t.Fatalf("%v: %s", err, stripJSONC([]byte(in)))
	}
	if got["share"] != "disabled" || got["url"] != "http://x//y/*z*/" || got["s"] != `a " // not a comment` || len(got["list"].([]any)) != 2 {
		t.Fatalf("got %v", got)
	}
}

// A commented opencode.json, or an opencode.jsonc, is still checked; a
// file that cannot be read at all is reported, not taken as no OpenCode.
func TestProjectOpenCodeConfig_JSONC(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write := func(name, s string) {
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("opencode.jsonc", `{
  // set up by hand
  "provider": {"zai": {"options": {"baseURL": "http://127.0.0.1:8787/api/paas/v4"}}},
  "share": "auto",
}`)
	if !projectOpenCodeConfiguredFor("127.0.0.1:8787") {
		t.Fatal("opencode.jsonc with comments not read")
	}
	if missing, _ := openCodeLockdownGaps("127.0.0.1:8787"); len(missing) == 0 {
		t.Fatal("expected gaps in a hand-made config")
	}
	write("opencode.json", `{"share": "disabled"`)
	if _, problems := projectOpenCodeConfig(); len(problems) != 1 || !strings.Contains(problems[0], "opencode.json") {
		t.Fatalf("problems = %v", problems)
	}
	if !projectOpenCodeConfiguredFor("127.0.0.1:8787") {
		t.Fatal("the readable file still counts")
	}
}

// The Messages-API check of opencode.json: what the wizard writes for the
// Messages API is flagged, its Chat Completions file is not, and an
// OpenAI-format provider whose base URL ends in /v1 is not either.
func TestOpenCodeMessagesProviders(t *testing.T) {
	const addr = "127.0.0.1:8787"
	dir := t.TempDir()
	t.Chdir(dir)
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir, addr, zaiPlan{coding: true}); !wrote {
		t.Fatal("expected the file to be written")
	}
	if ids := openCodeMessagesProviders(addr); len(ids) != 0 {
		t.Fatalf("Chat Completions setup flagged: %v", ids)
	}
	if wrote, _ := offerOpenCodeSettings(reader("\n"), dir, addr, zaiPlan{coding: true, messages: true}); !wrote {
		t.Fatal("expected the file to be rewritten")
	}
	if ids := openCodeMessagesProviders(addr); !slices.Equal(ids, []string{"zai-coding-plan"}) {
		t.Fatalf("Messages setup: %v", ids)
	}
	for cfg, want := range map[string][]string{
		`{"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787"}}}}`:                              {"anthropic"},
		`{"provider":{"x":{"options":{"baseURL":"http://127.0.0.1:8787/api/anthropic/v1"}}}}`:                     {"x"},
		`{"provider":{"x":{"npm":"@ai-sdk/openai-compatible","options":{"baseURL":"http://127.0.0.1:8787/v1"}}}}`: nil,
		// Not through this proxy: the lockdown check's business, not this one's.
		`{"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:87870"}}}}`: nil,
	} {
		if err := os.WriteFile("opencode.json", []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := openCodeMessagesProviders(addr); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", cfg, got, want)
		}
	}
}

// The folder-name warning names the agent that leaks the path, and none
// for OpenCode on Chat Completions only, whose path is scanned.
func TestCWDLeakAgent(t *testing.T) {
	for _, c := range []struct {
		claude, ocMessages, ocChat bool
		want                       string
	}{
		{true, false, false, "Claude Code"},
		{true, false, true, "Claude Code"}, // both agents: Claude Code still leaks it
		{false, true, false, "OpenCode"},
		{false, false, true, ""},
		{false, false, false, "unknown"},
	} {
		if got := cwdLeakAgent(c.claude, c.ocMessages, c.ocChat); got != c.want {
			t.Errorf("cwdLeakAgent(%v, %v, %v) = %q, want %q", c.claude, c.ocMessages, c.ocChat, got, c.want)
		}
	}
}

// The proxy's folder-name message, per folder: a warning for a Claude Code
// folder, an OpenCode-on-Messages folder and an unknown one; only an info
// note for an OpenCode-on-Chat folder.
func TestCWDLeakLogger(t *testing.T) {
	const addr = "127.0.0.1:8787"
	run := func(setup func(dir string)) string {
		dir := t.TempDir()
		t.Chdir(dir)
		setup(dir)
		var buf bytes.Buffer
		cwdLeakLogger(slog.New(slog.NewTextHandler(&buf, nil)), addr)(dir, "(?i)xyzcorp")
		return buf.String()
	}
	chat := run(func(dir string) { offerOpenCodeSettings(reader("\n"), dir, addr, zaiPlan{coding: true}) })
	if !strings.Contains(chat, "level=INFO") || !strings.Contains(chat, "redacted there") {
		t.Errorf("OpenCode on Chat Completions: %s", chat)
	}
	msgs := run(func(dir string) {
		offerOpenCodeSettings(reader("\n"), dir, addr, zaiPlan{coding: true, messages: true})
	})
	if !strings.Contains(msgs, "level=WARN") || !strings.Contains(msgs, "OpenCode on the Anthropic Messages API") {
		t.Errorf("OpenCode on Messages: %s", msgs)
	}
	unknown := run(func(string) {})
	for name, msg := range map[string]string{"OpenCode on Messages": msgs, "no agent set up": unknown} {
		if strings.Contains(msg, "pattern and WILL be sent") || !strings.Contains(msg, "refused, or sent") || !strings.Contains(msg, "--allow-unscanned-system") {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if !strings.Contains(unknown, "Claude Code's requests WILL be sent with it") {
		t.Errorf("no agent set up: %s", unknown)
	}
	claude := run(func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.local.json"), []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://`+addr+`"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		offerOpenCodeSettings(reader("\n"), dir, addr, zaiPlan{coding: true}) // both agents
	})
	if !strings.Contains(claude, "level=WARN") || !strings.Contains(claude, "WILL be sent to the upstream API unredacted. Claude Code puts a name built from this path") {
		t.Errorf("Claude Code and OpenCode: %s", claude)
	}

	if !strings.Contains(unknown, "level=WARN") || !strings.Contains(unknown, "other agents on the Anthropic Messages API") {
		t.Errorf("no agent configured: %s", unknown)
	}
}

// TestCheckUpstreamPlaceholder: the wizard's unedited manual skeleton is
// refused at startup, naming the file to edit; a real URL passes.
func TestCheckUpstreamPlaceholder(t *testing.T) {
	skeleton, err := url.Parse(manualUpstreamPlaceholder)
	if err != nil {
		t.Fatal(err)
	}
	err = checkUpstreamPlaceholder(skeleton, true, "/data/eng/upstream.txt")
	if err == nil || !strings.Contains(err.Error(), "/data/eng/upstream.txt") || !strings.Contains(err.Error(), "wizard") {
		t.Fatalf("skeleton from upstream.txt: got %v", err)
	}
	lower, _ := url.Parse("https://replace-me.example.com/v1")
	if err := checkUpstreamPlaceholder(lower, false, "/x"); err == nil || !strings.Contains(err.Error(), "--upstream") {
		t.Fatalf("skeleton via --upstream: got %v", err)
	}
	real, _ := url.Parse("https://api.z.ai/api/anthropic")
	if err := checkUpstreamPlaceholder(real, true, "/x"); err != nil {
		t.Fatalf("real upstream refused: %v", err)
	}
}

// TestPromptYesNo_UnrecognizedAsksAgain: an answer that is neither yes
// nor no is asked again rather than taken as no, which for "Block
// video?" would have saved "allow".
func TestPromptYesNo_UnrecognizedAsksAgain(t *testing.T) {
	cases := []struct {
		in         string
		defaultYes bool
		want       bool
	}{
		{"1\ny\n", false, true},
		{"1\nn\n", true, false},
		{"maybe\n\n", true, true},
		{"1\n", false, false}, // EOF after an unrecognized answer: the default
		{"1", true, true},     // unrecognized with no newline, then EOF
		{"YES\n", false, true},
	}
	for _, c := range cases {
		var got bool
		out := captureStdout(t, func() {
			got = promptYesNo(bufio.NewReader(strings.NewReader(c.in)), "Block video?", c.defaultYes)
		})
		if got != c.want {
			t.Errorf("input %q default %v: got %v, want %v (output %q)", c.in, c.defaultYes, got, c.want, out)
		}
	}
}

// TestKnownCategoryName: --disable accepts what `rules disable` accepts
// and nothing else.
func TestKnownCategoryName(t *testing.T) {
	for _, ok := range []string{"cloud", "cloud.aws", "allowlist", "allowlist.wellknown_platforms", "contact.email"} {
		if !knownCategoryName(ok) {
			t.Errorf("%q should be known", ok)
		}
	}
	for _, bad := range []string{"bogus.cat", "cloud.", "cloud.aw", "Cloud", ""} {
		if knownCategoryName(bad) {
			t.Errorf("%q should not be known", bad)
		}
	}
}

// OpenCode on Claude: the wizard asks for an Anthropic API key and writes
// OpenCode's own anthropic provider pointed at the proxy, replacing a z.ai
// setup, with the same lockdown the proxy checks at startup.
func TestOfferOpenCodeClaudeSettings(t *testing.T) {
	const addr = "127.0.0.1:8787"
	dir := t.TempDir()
	t.Chdir(dir)
	path := filepath.Join(dir, "opencode.json")
	existing := `{"theme":"dark","provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4","apiKey":"k-zai"}}},"model":"zai-coding-plan/glm-5.4"}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	var wrote, keySaved bool
	out := captureStdout(t, func() {
		wrote, keySaved = offerOpenCodeClaudeSettings(reader("\n\n\n"), dir, addr, "sk-ant-test")
	})
	if !wrote || !keySaved {
		t.Fatalf("wrote %v keySaved %v", wrote, keySaved)
	}
	if !strings.Contains(out, "holds your Anthropic key") {
		t.Errorf("output: %s", out)
	}
	cfg := readJSON(t, path)
	providers := cfg["provider"].(map[string]any)
	if _, ok := providers["zai-coding-plan"]; ok || len(providers) != 1 {
		t.Fatalf("providers = %v", providers)
	}
	opts := providers["anthropic"].(map[string]any)["options"].(map[string]any)
	if opts["baseURL"] != "http://127.0.0.1:8787/v1" || opts["apiKey"] != "sk-ant-test" {
		t.Fatalf("options = %v", opts)
	}
	if cfg["model"] != "anthropic/claude-opus-5-5" || cfg["small_model"] != "anthropic/claude-haiku-5-5" || cfg["theme"] != "dark" || cfg["websearch"] != false {
		t.Fatalf("cfg = %v", cfg)
	}
	if missing, search := openCodeLockdownGaps(addr); len(missing) != 0 || search {
		t.Fatalf("lockdown gaps %v, web search %v", missing, search)
	}
	if ids := openCodeMessagesProviders(addr); !slices.Equal(ids, []string{"anthropic"}) {
		t.Fatalf("Messages providers %v", ids)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}

	// A blank key keeps the one already there.
	if _, keySaved := offerOpenCodeClaudeSettings(reader("\n\n\n"), dir, addr, ""); !keySaved {
		t.Fatal("expected the key kept")
	}
	if k := readJSON(t, path)["provider"].(map[string]any)["anthropic"].(map[string]any)["options"].(map[string]any)["apiKey"]; k != "sk-ant-test" {
		t.Fatalf("apiKey = %v", k)
	}

	// Back to z.ai: the anthropic entry pointing at the proxy goes, and
	// its key is not offered to z.ai.
	if wrote, keySaved := offerOpenCodeSettings(reader("\n\n\n"), dir, addr, zaiPlan{coding: true}); !wrote || keySaved {
		t.Fatalf("wrote %v keySaved %v", wrote, keySaved)
	}
	if _, ok := readJSON(t, path)["provider"].(map[string]any)["anthropic"]; ok {
		t.Fatal("anthropic entry kept after switching to z.ai")
	}

	// An anthropic entry not pointing at this proxy is not this wizard's.
	other := `{"provider":{"anthropic":{"options":{"baseURL":"https://example.com/v1"}}}}`
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	offerOpenCodeSettings(reader("\n\n\n"), dir, addr, zaiPlan{coding: true})
	if _, ok := readJSON(t, path)["provider"].(map[string]any)["anthropic"]; !ok {
		t.Fatal("unrelated anthropic entry removed")
	}
}

func TestOfferAnthropicKey(t *testing.T) {
	var got string
	out := captureStdout(t, func() { got = offerAnthropicKey(reader("abc\nsk-ant-api03-x\n")) })
	if got != "sk-ant-api03-x" || !strings.Contains(out, "start with sk-ant-") {
		t.Fatalf("got %q, output: %s", got, out)
	}
	captureStdout(t, func() { got = offerAnthropicKey(reader("abc")) })
	if got != "" {
		t.Fatalf("end of input after a bad key: got %q", got)
	}
	captureStdout(t, func() { got = offerAnthropicKey(reader("\n")) })
	if got != "" {
		t.Fatalf("blank: got %q", got)
	}
}

// The API question says what each agent needs for Claude.
func TestOfferProviderSettingsFor_ClaudeWording(t *testing.T) {
	for c, want := range map[clientChoice]string{
		clientClaudeCode: "already signed in with",
		clientOpenCode:   "needs an Anthropic API key for OpenCode",
		clientBoth:       "OpenCode needs an",
	} {
		out := captureStdout(t, func() { offerProviderSettingsFor(reader("1\n"), "", c) })
		if !strings.Contains(out, want) || strings.Contains(out, "key set in the agent") {
			t.Errorf("%v: output %s", c, out)
		}
	}
}

// Switching from Claude to z.ai with no z.ai key typed: the Anthropic key
// is not reused, and the note about the other kind of z.ai key is not
// shown for it. A malformed z.ai entry is still replaced, as before.
func TestOfferOpenCodeSettings_FromClaudeNoKindNote(t *testing.T) {
	const addr = "127.0.0.1:8787"
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	existing := `{"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787/v1","apiKey":"sk-ant-x"}},"zai":null}}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	var keySaved bool
	out := captureStdout(t, func() {
		_, keySaved = offerOpenCodeSettings(reader("\n\n\n"), dir, addr, zaiPlan{coding: true})
	})
	if keySaved || strings.Contains(out, "was not reused") || strings.Contains(out, "sk-ant-x") {
		t.Fatalf("keySaved %v, output: %s", keySaved, out)
	}
	providers := readJSON(t, path)["provider"].(map[string]any)
	if _, ok := providers["anthropic"]; ok {
		t.Fatal("anthropic entry kept")
	}
	if _, ok := providers["zai"]; ok {
		t.Fatal("malformed zai entry kept")
	}
}

// With an opencode.jsonc in the folder, the Claude setup leaves it alone
// and prints the values, without the key.
func TestOfferOpenCodeClaudeSettings_JSONCLeftAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "opencode.jsonc"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wrote bool
	out := captureStdout(t, func() { wrote, _ = offerOpenCodeClaudeSettings(reader("\n"), dir, "127.0.0.1:8787", "sk-ant-secret") })
	if wrote || strings.Contains(out, "sk-ant-secret") || !strings.Contains(out, "<your Anthropic API key>") || !strings.Contains(out, `"anthropic/claude-opus-5-5"`) {
		t.Fatalf("wrote %v, output: %s", wrote, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "opencode.json")); err == nil {
		t.Fatal("opencode.json written beside opencode.jsonc")
	}
}

// A provider switch is not saved while a declined agent's settings still
// point at the proxy for the old provider: its key would go to the new
// one. With no such settings, or nothing declined, it is saved.
func TestSaveUpstreamAfterAgents(t *testing.T) {
	const addr = "127.0.0.1:8787"
	dir := t.TempDir()
	up := filepath.Join(t.TempDir(), "upstream.txt")
	save := func(claude, oc bool) string {
		captureStdout(t, func() {
			if _, err := saveUpstreamAfterAgents(up, zaiUpstreamURL, "", dir, addr, "redactproxy wizard", claude, oc); err != nil {
				t.Fatal(err)
			}
		})
		got, _, _ := readPersistedUpstream(up)
		return got
	}
	if err := writePersistedUpstream(up, zaiUpstreamURL); err != nil {
		t.Fatal(err)
	}
	// Declined, but no settings of its own: the switch is saved.
	if got := save(true, true); got != "" {
		t.Fatalf("no settings: upstream %q", got)
	}
	_ = writePersistedUpstream(up, zaiUpstreamURL)
	os.MkdirAll(filepath.Join(dir, ".claude"), 0o700)
	os.WriteFile(filepath.Join(dir, ".claude", "settings.local.json"), []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787/api/anthropic","ANTHROPIC_AUTH_TOKEN":"k"}}`), 0o600)
	if got := save(true, false); got != zaiUpstreamURL {
		t.Fatalf("Claude Code declined: upstream %q", got)
	}
	if got := save(false, false); got != "" {
		t.Fatalf("nothing declined: upstream %q", got)
	}
	_ = writePersistedUpstream(up, zaiUpstreamURL)
	os.WriteFile(filepath.Join(dir, "opencode.json"), []byte(`{"provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4"}}}}`), 0o600)
	if got := save(false, true); got != zaiUpstreamURL {
		t.Fatalf("OpenCode declined: upstream %q", got)
	}
}

// A key pasted at a yes/no prompt is not printed back; a short answer is.
func TestPromptYesNo_LongAnswerNotEchoed(t *testing.T) {
	out := captureStdout(t, func() { promptYesNo(reader("sk-ant-api03-secretvalue\ny\n"), "Q?", false) })
	if strings.Contains(out, "secretvalue") || !strings.Contains(out, "that answer not recognized") {
		t.Fatalf("output: %s", out)
	}
	out = captureStdout(t, func() { promptYesNo(reader("abc\ny\n"), "Q?", false) })
	if !strings.Contains(out, `"abc" not recognized`) {
		t.Fatalf("output: %s", out)
	}
}
