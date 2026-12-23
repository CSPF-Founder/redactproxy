package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenCodeCheck_AllConfigPlacesAndForms(t *testing.T) {
	const addr = "127.0.0.1:18990"
	const base = `{"share":"disabled","websearch":false,"enabled_providers":["zai"],"model":"zai/a","small_model":"zai/b","provider":{"zai":{"options":{"baseURL":"http://` + addr + `/v1"}}}}`
	const v2 = `{"share":"disabled","websearch":false,"enabled_providers":["zai"],"model":"zai/a","agents":{"title":{"model":"zai/b"}},"providers":{"zai":{"package":"@ai-sdk/anthropic","settings":{"baseURL":"http://` + addr + `/v1"}}}}`
	for name, c := range map[string]struct {
		files      map[string]string
		configured bool
		gap        string // "" for none
		problem    bool
	}{
		"wizard's file":        {map[string]string{"opencode.json": base}, true, "", false},
		"V2 names":             {map[string]string{"opencode.json": v2}, true, "", false},
		".opencode share":      {map[string]string{"opencode.json": base, ".opencode/opencode.json": `{"share":"auto"}`}, true, "share", false},
		".opencode model":      {map[string]string{"opencode.json": base, ".opencode/opencode.jsonc": `{"model":"openai/x"} // c`}, true, `"model"`, false},
		".opencode providers":  {map[string]string{"opencode.json": base, ".opencode/opencode.json": `{"enabled_providers":["zai","openai"]}`}, true, "enabled_providers", false},
		".opencode URL":        {map[string]string{"opencode.json": base, ".opencode/opencode.json": `{"provider":{"zai":{"options":{"baseURL":"https://api.z.ai/v1"}}}}`}, false, "", false},
		"V2 URL over V1":       {map[string]string{"opencode.json": strings.TrimSuffix(base, "}") + `,"providers":{"zai":{"settings":{"baseURL":"https://api.z.ai/v1"}}}}`}, false, "", false},
		".opencode models":     {map[string]string{"opencode.json": base, ".opencode/opencode.json": `{"provider":{"zai":{"models":{"a":{}}}}}`}, true, "", false},
		"only .opencode":       {map[string]string{".opencode/opencode.json": base}, true, "", false},
		"unreadable .opencode": {map[string]string{"opencode.json": base, ".opencode/opencode.json": `{"share":`}, true, "", true},
		"parent folder":        {map[string]string{"../opencode.json": base, "../.git/HEAD": ""}, true, "", false},
		"parent, no repo":      {map[string]string{"../opencode.json": base}, false, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "p")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFiles(t, dir, c.files)
			t.Chdir(dir)
			if got := projectOpenCodeConfiguredFor(addr); got != c.configured {
				t.Fatalf("configured = %v, want %v", got, c.configured)
			}
			if _, problems := projectOpenCodeConfig(); (len(problems) > 0) != c.problem {
				t.Errorf("problems = %q", problems)
			}
			if !c.configured {
				return
			}
			gaps, _ := openCodeLockdownGaps(addr)
			if all := strings.Join(gaps, "\n"); (c.gap == "") != (all == "") || !strings.Contains(all, c.gap) {
				t.Errorf("gaps = %q, want %q", gaps, c.gap)
			}
		})
	}
	t.Run("V2 Messages provider", func(t *testing.T) {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"opencode.json": v2})
		t.Chdir(dir)
		if ids := openCodeMessagesProviders(addr); len(ids) != 1 {
			t.Errorf("ids = %q", ids)
		}
	})
}
