package proxyserver

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
	bolt "go.etcd.io/bbolt"
)

// blockedForms are the placeholders a block entry may have in a store: a
// long one of v1.0.0, and those made now.
var blockedForms = []string{
	"tok-blocked-0123456789abcdef0123456789abcdef",
	"tok-blocked-fedcba987654",
	"tok-blocked-name-00aa11bb22cc",
	"tok-blocked-face-00aa11bb22cc",
	"tok-blocked-abcdefghijklmnopqrst-00aa11bb22cc",
}

// TestTextStream_BlockedForms cuts each at every place.
func TestTextStream_BlockedForms(t *testing.T) {
	long := strings.Repeat("a", 130)
	for i, tok := range blockedForms {
		store := storeOf(t, blockedForms)
		e := redact.New(store, redact.DefaultDetectors()...)
		real, _ := store.LookupReal(tok)
		if len(tok) > maxHeldTokenRunBytes {
			t.Errorf("%s is longer than what is held back", tok)
		}
		for _, around := range []string{"see % now", "%", "my%s", "face%0123456789abcdef0123", `{"a":"%"}`, "https://x.test/%?q=1", long + "/%/" + long, "%" + blockedForms[(i+1)%len(blockedForms)]} {
			s := strings.Replace(around, "%", tok, 1)
			want := e.Detokenize(s)
			if !strings.Contains(want, real) {
				t.Errorf("%q came back as %q", s, want)
			}
			for cut := range len(s) {
				first := []byte(s[:cut])
				n := min(e.SafeFlushPoint(first), textFlushBoundary(first))
				n = e.KeepWholeSpans(first, n)
				if got := e.Detokenize(s[:n]) + e.Detokenize(s[n:]); got != want {
					t.Errorf("%q cut at %d and let go up to %d: %q", s, cut, n, got)
				}
			}
		}
	}
}

func storeOf(t *testing.T, tokens []string) *tokenstore.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		meta, _ := json.Marshal(map[string]string{"entity_type": "custom_block", "first_seen": "2026-09-05T10:00:00Z"})
		for i, tok := range tokens {
			real := "Zorblax-" + string(rune('A'+i))
			for _, p := range [][3]string{{"r2t", real, tok}, {"t2r", tok, real}, {"meta", real, string(meta)}, {"spans", tok, "\x01"}} {
				b, err := tx.CreateBucketIfNotExists([]byte(p[0]))
				if err != nil {
					return err
				}
				if err := b.Put([]byte(p[1]), []byte(p[2])); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if cerr := db.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
