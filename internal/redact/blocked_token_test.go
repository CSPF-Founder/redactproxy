package redact

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
	bolt "go.etcd.io/bbolt"
)

// storedValue is a value and the placeholder a test wants it to have.
type storedValue struct {
	real, token string
	typ         tokenstore.EntityType
}

// openStoreWith opens a store that has those, as an earlier version left it.
func openStoreWith(t *testing.T, values ...storedValue) *tokenstore.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.db")
	if len(values) == 0 {
		store, err := tokenstore.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		put := func(bucket, key, value string) error {
			b, err := tx.CreateBucketIfNotExists([]byte(bucket))
			if err != nil {
				return err
			}
			return b.Put([]byte(key), []byte(value))
		}
		for _, v := range values {
			meta, _ := json.Marshal(map[string]string{"entity_type": string(v.typ), "first_seen": "2026-09-05T10:00:00Z"})
			for _, p := range [][3]string{{"r2t", v.real, v.token}, {"t2r", v.token, v.real}, {"meta", v.real, string(meta)}, {"spans", v.token, "\x01"}} {
				if err := put(p[0], p[1], p[2]); err != nil {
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

const (
	longBlocked  = "tok-blocked-0123456789abcdef0123456789abcdef"
	shortBlocked = "tok-blocked-fedcba987654"
)

var shortBlockedRe = regexp.MustCompile(`^tok-blocked-[0-9a-f]{12}$`)

func blockingEngine(t *testing.T, store *tokenstore.Store, values ...string) *Engine {
	t.Helper()
	var res []*regexp.Regexp
	for _, v := range values {
		res = append(res, regexp.MustCompile("(?i)"+regexp.QuoteMeta(v)))
	}
	return New(store, append(DefaultDetectors(), NewBlockDetector(res))...)
}

func TestBlockedToken_IsShort(t *testing.T) {
	e := blockingEngine(t, openStoreWith(t), "zorblax")
	if out := mustTokenize(t, e, "zorblax"); !shortBlockedRe.MatchString(out) {
		t.Errorf("a block entry is sent as %q", out)
	}
}

// A long one of an earlier version stays, and comes back.
func TestBlockedToken_LongOneStays(t *testing.T) {
	e := blockingEngine(t, openStoreWith(t, storedValue{"zorblax", longBlocked, tokenstore.EntityCustomBlock}), "zorblax", "quill")
	out := mustTokenize(t, e, "zorblax and quill")
	short, ok := strings.CutPrefix(out, longBlocked+" and ")
	if !ok || !shortBlockedRe.MatchString(short) {
		t.Fatalf("sent as %q", out)
	}
	if back := e.Detokenize(out); back != "zorblax and quill" {
		t.Errorf("came back as %q", back)
	}
}

// Whatever a model glues to one, hex digits too, it is restored, and the
// start of a long one is never taken for a short one.
func TestBlockedToken_Glued(t *testing.T) {
	store := openStoreWith(t,
		storedValue{"Zorblax", longBlocked, tokenstore.EntityCustomBlock},
		storedValue{"Quill", shortBlocked, tokenstore.EntityCustomBlock},
		storedValue{"WRONG", longBlocked[:24], tokenstore.EntityCustomBlock})
	e := New(store, DefaultDetectors()...)
	for _, c := range [][2]string{{longBlocked, "Zorblax"}, {shortBlocked, "Quill"}} {
		for _, before := range []string{"", " ", "my", "face", "0", "_", "-", "%20", `\n`, "https://x.test/", shortBlocked} {
			for _, after := range []string{"", " ", "s", "corp", "a", "abc", "0123456789abcdef0123", "0123456789abcdef01234567", "-0123", "_db", ".test", "%20x", shortBlocked, longBlocked} {
				was := strings.NewReplacer(longBlocked, "Zorblax", shortBlocked, "Quill")
				if got, want := e.Detokenize(before+c[0]+after), was.Replace(before)+c[1]+was.Replace(after); got != want {
					t.Errorf("%q came back as %q, not %q", before+c[0]+after, got, want)
				}
			}
		}
	}
	unknown := "tok-blocked-aaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb"
	if got := e.Detokenize(unknown); got != unknown {
		t.Errorf("one that is not in the store became %q", got)
	}
}

// The name before the "@" of a blocked word is hidden behind either.
func TestBlockedToken_NameBeforeIt(t *testing.T) {
	for _, store := range []*tokenstore.Store{openStoreWith(t), openStoreWith(t, storedValue{"widgetcorp", longBlocked, tokenstore.EntityCustomBlock})} {
		e := blockingEngine(t, store, "widgetcorp")
		for _, at := range []string{"@", "%40", "&#64;", "[at]"} {
			for _, after := range []string{"", " x", "abc", "0123456789abcdef0123456789"} {
				in := "to jane.roe" + at + "widgetcorp" + after
				out := mustTokenize(t, e, in)
				if strings.Contains(out, "jane") || strings.Contains(out, "widgetcorp") {
					t.Errorf("%q is sent as %q", in, out)
				}
				if back := e.Detokenize(out); back != in {
					t.Errorf("%q came back as %q", in, back)
				}
			}
		}
	}
}

// What was replaced stays whole when a word added later, or a detector, can
// be read into it.
func TestBlockedToken_StaysWholeAfterRuleChange(t *testing.T) {
	e := blockingEngine(t, openStoreWith(t, storedValue{"zorblax", longBlocked, tokenstore.EntityCustomBlock}), "zorblax", "quill")
	in := "NTLM hash of zorblax: quill"
	out := mustTokenize(t, e, in)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)zorblax|quill"), regexp.MustCompile("blocked"), regexp.MustCompile("abc|0|1|2")})))
	if again := mustTokenize(t, e, out); again != out {
		t.Errorf("%q was replaced again: %q", out, again)
	}
	if back := e.Detokenize(out); back != in {
		t.Errorf("%q came back as %q", in, back)
	}
}

// BenchmarkDetokenize_ManyBlocked is 1 MB with 20,000 placeholders in it.
func BenchmarkDetokenize_ManyBlocked(b *testing.B) {
	store, err := tokenstore.Open(filepath.Join(b.TempDir(), "tokens.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	var toks []string
	for i := range 100 {
		tok, err := store.GetOrCreateToken(fmt.Sprintf("Zorblax %d", i), tokenstore.EntityCustomBlock)
		if err != nil {
			b.Fatal(err)
		}
		toks = append(toks, tok)
	}
	var sb strings.Builder
	for i := range 20000 {
		n := sb.Len()
		sb.WriteString(toks[i%100])
		for sb.Len() < n+52 {
			sb.WriteString(" line")
		}
	}
	e := New(store, DefaultDetectors()...)
	b.SetBytes(int64(sb.Len()))
	for b.Loop() {
		e.Detokenize(sb.String())
	}
}
