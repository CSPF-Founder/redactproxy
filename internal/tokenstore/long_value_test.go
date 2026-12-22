package tokenstore

import (
	"path/filepath"
	"strings"
	"testing"
)

// A file sent as base64 is one value, longer than bbolt takes as a key.
func TestLongValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	reals := []string{strings.Repeat("a", 32768), strings.Repeat("a", 32769), strings.Repeat("a", 32769) + "b", strings.Repeat("c", 2<<20)}
	var tokens []string
	for i, r := range reals {
		if i%2 == 0 {
			tok, err := s.GetOrCreateToken(r, EntityCustomBlock)
			if err != nil {
				t.Fatal(err)
			}
			tokens = append(tokens, tok)
			continue
		}
		toks, err := s.MintAndRegisterSpan([]string{r}, []EntityType{EntityPassword}, func(t []string) string { return t[0] })
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, toks[0])
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	entries, err := s.List()
	if err != nil || len(entries) != len(reals) {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
	labelled, _ := s.LabelOnlyValues()
	for i, r := range reals {
		if tok, _ := s.LookupToken(r); tok != tokens[i] {
			t.Errorf("value %d has token %q after reopening, want %q", i, tok, tokens[i])
		}
		if real, _ := s.LookupReal(tokens[i]); real != r {
			t.Errorf("token %d gives %d characters", i, len(real))
		}
		if entries[i].Real != r || entries[i].Token != tokens[i] {
			t.Errorf("entry %d is not value %d", i, i)
		}
		if _, ok := labelled[r]; ok != (i%2 == 1) {
			t.Errorf("value %d known by its label = %v", i, ok)
		}
	}
	if ok, err := s.Delete(reals[1]); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if entries, err = s.List(); err != nil || len(entries) != len(reals)-1 {
		t.Errorf("%d entries after a delete, %v", len(entries), err)
	}
}
