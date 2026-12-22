package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestTokens_LongValue(t *testing.T) {
	long := strings.Repeat("QUJD", 30000) + "\nQUJD"
	if got := shownValue(long); len(got) > 100 || strings.Contains(got, "\n") || !strings.Contains(got, "(120005 characters)") {
		t.Errorf("shown as %q", got)
	}
	if got := shownValue("Winter#2024x"); got != "Winter#2024x" {
		t.Errorf("shown as %q", got)
	}
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	tok, err := store.GetOrCreateToken(long, tokenstore.EntityCustomBlock)
	if err != nil {
		t.Fatal(err)
	}
	if err := removeToken(store, tok, "show"); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupToken(long); ok {
		t.Error("still there after removing it by its placeholder")
	}
}
