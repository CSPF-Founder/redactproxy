package redact

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// TestKnownValues_HistoryRoundTrip reproduces the leak found in a long
// live session: a value caught only by its label is restored for the
// operator, and Claude Code then re-sends the reply as history without
// the label. Every later occurrence must get the same token.
func TestKnownValues_HistoryRoundTrip(t *testing.T) {
	e, _ := newTestEngine(t)
	cases := map[string]string{
		"password: Winter#2024x":                            "The decoded file gives the password as Winter#2024x.",
		"Authorization: Bearer " + bearerFixture:            "I sent " + bearerFixture + " in the header.",
		"admin NTLM hash: 8846f7eaee8fb117ad06bdd830b7586c": "Cracking 8846f7eaee8fb117ad06bdd830b7586c offline.",
	}
	for labelled, history := range cases {
		first, err := e.Tokenize(labelled)
		if err != nil {
			t.Fatal(err)
		}
		reply := e.Detokenize("Noted: " + strings.SplitN(first, " ", 2)[1])
		if !strings.Contains(reply, strings.SplitN(labelled, " ", 2)[1]) {
			t.Fatalf("setup: reply not restored: %q", reply)
		}
		later, err := e.Tokenize(history)
		if err != nil {
			t.Fatal(err)
		}
		secret := secretOf(labelled)
		if strings.Contains(later, secret) {
			t.Errorf("value leaked once its label was gone:\n  %q", later)
			continue
		}
		tok := strings.TrimPrefix(first, labelled[:len(labelled)-len(secret)])
		if !strings.Contains(later, tok) {
			t.Errorf("expected the same token %q, got %q", tok, later)
		}
		if back := e.Detokenize(later); back != history {
			t.Errorf("round trip: %q", back)
		}
	}
}

func secretOf(labelled string) string {
	f := strings.Fields(labelled)
	return f[len(f)-1]
}

const bearerFixture = "sk-test-abcdefghijklmnopqrstuvwxyz0123456789"

// TestKnownValues_LimitsToWholeStrongValues: only the value standing on
// its own is matched, and weak values are not chased through ordinary
// text, since that would redact a common word everywhere.
func TestKnownValues_LimitsToWholeStrongValues(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, in := range []string{"password: Winter#2024x", "password: hunter22", "pwd: Abcdef", "password: 123456"} {
		if _, err := e.Tokenize(in); err != nil {
			t.Fatal(err)
		}
	}
	for _, in := range []string{
		"Winter#2024xyz is another string",
		"xWinter#2024x is too",
		"the word hunter22x and myhunter22",
		"a plain 123456 and Abcdef",
	} {
		if out, _ := e.Tokenize(in); out != in {
			t.Errorf("changed:\n  in:  %q\n  out: %q", in, out)
		}
	}
	if out, _ := e.Tokenize("(Winter#2024x) and 'hunter22'"); strings.Contains(out, "Winter#2024x") || strings.Contains(out, "hunter22") {
		t.Errorf("standalone known values next to punctuation not redacted: %q", out)
	}
}

// TestKnownValues_SurviveRestartAndRemoval: the set is rebuilt from the
// store when the proxy restarts, and a removed mapping stops being
// chased.
func TestKnownValues_SurviveRestartAndRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.db")
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e := New(store, DefaultDetectors()...)
	if _, err := e.Tokenize("password: Winter#2024x"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	e = New(store, DefaultDetectors()...)
	const in = "it is still Winter#2024x"
	if out, _ := e.Tokenize(in); strings.Contains(out, "Winter#2024x") {
		t.Fatalf("known value forgotten after reopening the store: %q", out)
	}
	if removed, err := store.Delete("Winter#2024x"); err != nil || !removed {
		t.Fatalf("delete: %v %v", removed, err)
	}
	if out, _ := e.Tokenize(in); out != in {
		t.Fatalf("removed value still redacted without its label: %q", out)
	}
}

// A text cached before a label-only secret became known is scanned again
// when it contains that secret, and kept from the cache when it does not.
func TestKnownValues_CacheAfterNewSecret(t *testing.T) {
	e, store := newTestEngine(t)
	early := "the backup script mentions Summer#2031q somewhere"
	other := "nothing secret in this tool output at all"
	for _, s := range []string{early, other} {
		out, err := e.Tokenize(s)
		if err != nil {
			t.Fatal(err)
		}
		if out != s {
			t.Fatalf("setup: %q was changed to %q", s, out)
		}
	}
	if _, err := e.Tokenize("password: Summer#2031q"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Tokenize(early)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Summer#2031q") {
		t.Fatalf("cached text served without the newly known secret: %q", out)
	}
	if out2, _ := e.Tokenize(other); out2 != other {
		t.Fatalf("unrelated text changed: %q", out2)
	}
	gen := e.gen.Load() + store.DeleteCount()
	if _, ver, _, ok := e.cache.get(other, gen); !ok || ver != store.LabelOnlyVersion() {
		t.Fatalf("unrelated text should stay cached and move to the new version: ok %v ver %d want %d", ok, ver, store.LabelOnlyVersion())
	}
}

// A block rule added by hand after a text was cached applies to that text
// on its next request, also when label-only secrets were found in between
// (the cache entry is then behind on both counts).
func TestKnownValues_CacheThenManualBlock(t *testing.T) {
	e, _ := newTestEngine(t)
	text := "status page for Zorgonex shows build 41 healthy"
	if out, err := e.Tokenize(text); err != nil || out != text {
		t.Fatalf("setup: %q, %v", out, err)
	}
	if _, err := e.Tokenize("password: Autumn#2032z"); err != nil {
		t.Fatal(err)
	}
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)zorgonex`)})))
	out, err := e.Tokenize(text)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Zorgonex") {
		t.Fatalf("manual block not applied to cached text: %q", out)
	}
}

// A secret removed with `tokens remove` and then found by its label again
// must be redacted in a text that was cached while it was gone, when the
// text still holds it in clear. Found in review: the cache remembered only
// when a value was first seen, so the re-added value looked old.
func TestKnownValues_CacheAfterRemoveAndReadd(t *testing.T) {
	e, store := newTestEngine(t)
	const secret = "Winter#2024x"
	if _, err := e.Tokenize("password: " + secret); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Tokenize("warm up"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.Delete(secret); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	text := "the decoded file says it is " + secret + " here"
	if out, _ := e.Tokenize(text); out != text {
		t.Fatalf("while removed the value is not known, so the text stays as is: %q", out)
	}
	if _, err := e.Tokenize("password: " + secret); err != nil {
		t.Fatal(err)
	}
	out, err := e.Tokenize(text)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("cached text served with the re-added secret in clear: %q", out)
	}
}

// Random runs of new secrets, removals, re-adds and history texts: the
// cached engine must always give what a fresh engine on the same store
// gives, which has no cache.
func TestKnownValues_CacheMatchesRescan(t *testing.T) {
	secrets := []string{"Winter#2024x", "Autumn#2031y", "Spring$2027z", "Ce1lar!Door9"}
	for seed := int64(1); seed <= 25; seed++ {
		rng := rand.New(rand.NewSource(seed))
		e, store := newTestEngine(t)
		var texts []string
		for i := 0; i < 8; i++ {
			text := fmt.Sprintf("history %d:", i)
			for _, s := range secrets {
				if rng.Intn(2) == 0 {
					text += " notes mention " + s + ","
				}
			}
			texts = append(texts, text)
		}
		for step := 0; step < 120; step++ {
			s := secrets[rng.Intn(len(secrets))]
			switch rng.Intn(4) {
			case 0:
				if _, err := e.Tokenize("password: " + s); err != nil {
					t.Fatal(err)
				}
			case 1:
				if _, err := store.Delete(s); err != nil {
					t.Fatal(err)
				}
			default:
				text := texts[rng.Intn(len(texts))]
				got, err := e.Tokenize(text)
				if err != nil {
					t.Fatal(err)
				}
				want, err := New(store, DefaultDetectors()...).Tokenize(text)
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Fatalf("seed %d step %d: cached %q, rescan %q", seed, step, got, want)
				}
			}
		}
	}
}

// TestKnownValue_RepeatInSameTextFirstTime: a password learnt from its
// label is also replaced where the same text repeats it without one, on
// the first request, and both places get the same placeholder.
func TestKnownValue_RepeatInSameTextFirstTime(t *testing.T) {
	e, store := newCorpusEngine(t)
	in := "password: Winter2026!xY\nlater: Winter2026!xY was reused on 10.42.17.23\n"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Winter2026") {
		t.Fatalf("unlabelled repeat sent in clear: %q", out)
	}
	tok, ok := store.LookupToken("Winter2026!xY")
	if !ok || strings.Count(out, tok) != 2 {
		t.Fatalf("expected the same placeholder twice, got %q", out)
	}
	if got := e.Detokenize(out); got != in {
		t.Fatalf("round trip: %q", got)
	}
	if again, _ := e.Tokenize(in); again != out {
		t.Fatalf("second call differs: %q vs %q", again, out)
	}
}

// TestKnownValue_LongerNewPasswordInSameText: with "Winter2026!" already
// known, a text that labels "Winter2026!xY" and repeats it must not match
// the repeat as the shorter value and send "xY" in clear.
func TestKnownValue_LongerNewPasswordInSameText(t *testing.T) {
	e, store := newCorpusEngine(t)
	if _, err := e.Tokenize("password: Winter2026!"); err != nil {
		t.Fatal(err)
	}
	in := "password: Winter2026!xY\nlater: Winter2026!xY was reused\n"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := store.LookupToken("Winter2026!xY")
	if !ok || strings.Count(out, tok) != 2 || strings.Contains(out, "xY") {
		t.Fatalf("repeat not replaced as the new value: %q", out)
	}
	if got := e.Detokenize(out); got != in {
		t.Fatalf("round trip: %q", got)
	}
}
