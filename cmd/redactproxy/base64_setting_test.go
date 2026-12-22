package main

import (
	"path/filepath"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

func TestBase64Setting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	run := func(answer string) (on, stored bool) {
		t.Helper()
		got := offerBase64Check(reader(answer), path)
		if got == nil {
			t.Fatal("not asked")
		}
		cfg, err := rules.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg.EnsureAllCategories(redact.AllCategoryInfo())
		setBase64Check(cfg, got)
		if err := cfg.Save(path); err != nil {
			t.Fatal(err)
		}
		c, err := cfg.Compile()
		if err != nil {
			t.Fatal(err)
		}
		return *got, !c.Disabled["encoded.base64"]
	}
	// A new engagement, then second runs, where Enter keeps the setting.
	for _, step := range []struct {
		answer string
		want   bool
	}{{"\n", true}, {"n\n", false}, {"\n", false}, {"y\n", true}, {"\n", true}} {
		if on, stored := run(step.answer); on != step.want || stored != step.want {
			t.Errorf("answer %q: on %v, stored %v, want %v", step.answer, on, stored, step.want)
		}
	}
	// rules.json from before the category existed.
	old := &rules.Config{Categories: map[string]rules.CategoryState{"cloud.aws": {Enabled: false}}}
	old.EnsureAllCategories(redact.AllCategoryInfo())
	if s := old.Categories["encoded.base64"]; !s.Enabled || s.Description == "" || s.Warning == "" {
		t.Errorf("old file: %+v", s)
	}
}
