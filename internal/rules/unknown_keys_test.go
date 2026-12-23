package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad_UnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	for in, want := range map[string]string{
		`{"blok":[{"value":"acme"}]}`:                                                       `"blok"`,
		`{"block":[{"value":"a","regx":true}]}`:                                             `"regx" in block entry 1`,
		`{"allow":[{"value":"a"},{"value":"b","domain":true}]}`:                             `"domain" in allow entry 2`,
		`{"categories":{"cloud.aws":{"enable":false}}}`:                                     `"enable" in category cloud.aws`,
		`{"zz":1,"aa":2}`:                                                                   `"aa", "zz"`,
		`{"Block":[{"Value":"acme","is_domain":true}],"IMAGES":"allow"}`:                    "",
		`{"categories":{"gone.category":{"enabled":false,"description":"x"}},"block":null}`: "",
		`{}`: "",
	} {
		if err := os.WriteFile(path, []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", in, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "newer redactproxy") {
			t.Errorf("%s: %v, want %s named", in, err, want)
		}
	}
}

// A typing mistake made while the proxy runs keeps the rules in force, is
// reported once, and the corrected file is loaded.
func TestWatcher_UnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	write := func(s string, at time.Time) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	write(`{"block":[{"value":"acme"}]}`, now)
	var loaded []*Config
	var errs []error
	w := NewWatcher(path, time.Hour, func(c *Config) { loaded = append(loaded, c) }, func(e error) { errs = append(errs, e) })
	write(`{"blok":[{"value":"acme"}]}`, now.Add(time.Second))
	for range 3 {
		w.checkOnce()
	}
	if len(loaded) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "blok") {
		t.Fatalf("%d loaded, errors %v", len(loaded), errs)
	}
	write(`{"block":[{"value":"acme"},{"value":"b"}]}`, now.Add(2*time.Second))
	w.checkOnce()
	if len(loaded) != 1 || len(loaded[0].Block) != 2 {
		t.Fatalf("not loaded again: %v", loaded)
	}
}
