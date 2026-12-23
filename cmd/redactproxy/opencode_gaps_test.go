package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// A field of a type the check does not expect must not silence what it
// finds in the others.
func TestOpenCodeLockdownGaps_UnreadableField(t *testing.T) {
	const addr = "127.0.0.1:8787"
	const prov = `"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}}`
	const rest = `"enabled_providers":["anthropic"],"model":"anthropic/x","small_model":"anthropic/x"`
	for name, c := range map[string]struct {
		cfg       string
		want, not []string
		search    bool
	}{
		"websearch object, sharing on": {`{"share":"auto","websearch":{"provider":"x"},` + prov + `,` + rest + `}`, []string{`"share": "disabled"`, `"websearch": not verified`}, []string{"model"}, true},
		"share is an object":           {`{"share":{"mode":"auto"},"websearch":false,` + prov + `,` + rest + `}`, []string{`"share": not verified`}, []string{"model"}, false},
		"model is an object":           {`{"share":"disabled","websearch":false,` + prov + `,"enabled_providers":["anthropic"],"model":{"id":"openai/x"},"small_model":"anthropic/x"}`, []string{`"model": not verified`}, []string{"small_model"}, false},
		"enabled_providers is a map":   {`{"share":"disabled","websearch":false,` + prov + `,"enabled_providers":{"openai":true},"model":"anthropic/x","small_model":"anthropic/x"}`, []string{`"enabled_providers": not verified`}, []string{"model"}, false},
		"another provider is odd": {`{"share":"disabled","websearch":false,"provider":{"other":"x","odd":{"options":{"baseURL":7}},"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}},` + rest + `}`,
			[]string{`"provider.odd": not verified`, `"provider.other": not verified`}, []string{"model"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.WriteFile("opencode.json", []byte(c.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if !projectOpenCodeConfiguredFor(addr) {
				t.Error("not seen as using this proxy")
			}
			if ids := openCodeMessagesProviders(addr); !slices.Equal(ids, []string{"anthropic"}) {
				t.Errorf("Messages providers = %v", ids)
			}
			gaps, search := openCodeLockdownGaps(addr)
			all := strings.Join(gaps, "\n")
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("%s missing from:\n%s", w, all)
				}
			}
			for _, n := range c.not {
				if strings.Contains(all, `"`+n+`"`) {
					t.Errorf("%s wrongly in:\n%s", n, all)
				}
			}
			if search != c.search {
				t.Errorf("web search on = %v", search)
			}
		})
	}
}
