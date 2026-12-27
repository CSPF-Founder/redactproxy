package redact

import (
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// patternMatches is how known values were found before: one pattern of all of
// them, the longest first. knownMatches has to find the same.
func patternMatches(types map[string]tokenstore.EntityType) func(string) [][2]int {
	var values []string
	for v := range types {
		values = append(values, v)
	}
	slices.SortFunc(values, func(a, b string) int { // of two as long, a name comes second
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return strings.Compare(b, a)
	})
	for i, v := range values {
		if name, ok := strings.CutPrefix(v, anyCase); ok {
			values[i] = "(?i:" + regexp.QuoteMeta(name) + ")"
		} else {
			values[i] = regexp.QuoteMeta(v)
		}
	}
	if len(values) == 0 {
		return func(string) [][2]int { return nil }
	}
	re := regexp.MustCompile(strings.Join(values, "|"))
	return func(text string) (out [][2]int) {
		for _, m := range re.FindAllStringIndex(text, -1) {
			out = append(out, [2]int{m[0], m[1]})
		}
		return out
	}
}

// learn makes values known, as a password, a Windows user or a client's name.
func learn(t *testing.T, store *tokenstore.Store, value string, typ tokenstore.EntityType) {
	t.Helper()
	if _, err := store.GetOrCreateToken(value, typ); err != nil {
		t.Fatal(err)
	}
}

func TestKnownMatches_AsThePattern(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	parts := []string{"ab", "B1", "!x", "c", "Kk", "ü", "Ü", "ß", "\u212a", "ſ", "s", "S", "é", " ", "-", "9", "İ", "語", "Σ", "ς", "σ"}
	word := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(parts[rnd.Intn(len(parts))])
		}
		return b.String()
	}
	found := 0
	for range 150 {
		types := map[string]tokenstore.EntityType{}
		var exact, names []string
		for range 1 + rnd.Intn(60) {
			if v := word(1 + rnd.Intn(5)); rnd.Intn(2) == 0 {
				if _, ok := types[v]; !ok {
					types[v] = tokenstore.EntityPassword
					exact = append(exact, v)
				}
			} else if v = strings.ToLower(strings.NewReplacer("\u212a", "k", "ſ", "s", "İ", "i").Replace(v)); types[anyCase+v] == "" {
				types[anyCase+v] = tokenstore.EntityWinUser
				names = append(names, foldCase(v).text)
			}
		}
		old, byExact, byName := patternMatches(types), newValueIndex(exact, nil), newValueIndex(names, nil)
		for range 30 {
			text := word(rnd.Intn(40))
			want, got := old(text), knownMatches(text, byExact, byName)
			found += len(want)
			if !slices.Equal(want, got) {
				t.Fatalf("in %q\n of %q\n the pattern finds %v, the index %v", text, types, want, got)
			}
		}
	}
	if found < 10000 {
		t.Errorf("only %d matches compared", found)
	}
}

// The time grows with the text, not with the number of known values.
func TestKnownValues_ManyLogins(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("measures time")
	}
	var dump strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&dump, "BRIGHTMOOR\\user%d:pass%d!Xy\n", i, i)
	}
	other := strings.Repeat("2026-01-05 10:11:12 worker 17 finished job 4711 in 35 ms\n", 1800)
	e, _ := newTestEngine(t)
	start := time.Now()
	if out := hidden(t, e, dump.String()); strings.Contains(out, "pass39") || strings.Contains(out, "user39") {
		t.Error("a login was sent")
	}
	hidden(t, e, other)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("4,000 logins and 100 KB more took %v", took)
	}
	if out := hidden(t, e, "it was pass3999!Xy of USER3999"); strings.Contains(out, "3999") {
		t.Errorf("sent as %q", out)
	}
}

// A text sent before many values became known is looked at again for them.
func TestKnownValues_ManyAddedLater(t *testing.T) {
	e, store := newTestEngine(t)
	early, other := "the note says Harbor77!x and QUILLFEATHER", "nothing in here"
	unchangedWith(t, e, early, other)
	for i := range 40 {
		learn(t, store, fmt.Sprintf("pass%d!Xy", i), tokenstore.EntityPassword)
	}
	unchangedWith(t, e, early, other)
	for i := range 40 {
		learn(t, store, fmt.Sprintf("word%d!Xy", i), tokenstore.EntityPassword)
	}
	learn(t, store, "Harbor77!x", tokenstore.EntityPassword)
	learn(t, store, "quillfeather", tokenstore.EntityWinUser)
	if out := hidden(t, e, early); strings.Contains(out, "Harbor") || strings.Contains(out, "QUILL") {
		t.Errorf("sent as %q", out)
	}
	unchangedWith(t, e, other)
}

func unchangedWith(t *testing.T, e *Engine, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if out, err := e.Tokenize(text); err != nil || out != text {
			t.Errorf("%q was sent as %q, %v", text, out, err)
		}
	}
}
