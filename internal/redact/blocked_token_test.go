package redact

import (
	"encoding/base64"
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
	writeStore(t, path, values...)
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func writeStore(t *testing.T, path string, values ...storedValue) {
	t.Helper()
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
}

const (
	longBlocked  = "tok-blocked-0123456789abcdef0123456789abcdef"
	shortBlocked = "tok-blocked-fedcba987654"
	labelBlocked = "tok-blocked-name-00aa11bb22cc"
	hexLabel     = "tok-blocked-face-00aa11bb22cc"
	hexShort     = "tok-blocked-abcdefabcdef" // all letters, as a label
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
		storedValue{"Harbor", labelBlocked, tokenstore.EntityCustomBlock},
		storedValue{"Lane", hexLabel, tokenstore.EntityCustomBlock},
		storedValue{"Widget", hexShort, tokenstore.EntityCustomBlock},
		storedValue{"WRONG", longBlocked[:24], tokenstore.EntityCustomBlock})
	e := New(store, DefaultDetectors()...)
	for _, c := range [][2]string{{longBlocked, "Zorblax"}, {shortBlocked, "Quill"}, {labelBlocked, "Harbor"}, {hexLabel, "Lane"}, {hexShort, "Widget"}} {
		for _, before := range []string{"", " ", "my", "face", "0", "_", "-", "%20", `\n`, "https://x.test/", shortBlocked} {
			for _, after := range []string{"", " ", "s", "corp", "a", "abc", "0123456789abcdef0123", "0123456789abcdef01234567", "-0123", "-0123456789ab", "ab-0123456789ab", "_db", ".test", "%20x", shortBlocked, longBlocked} {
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
	for _, store := range []*tokenstore.Store{openStoreWith(t), openStoreWith(t, storedValue{"widgetcorp", longBlocked, tokenstore.EntityCustomBlock}), openStoreWith(t, storedValue{"widgetcorp", labelBlocked, tokenstore.EntityCustomBlock})} {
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

func labelledEngine(store *tokenstore.Store, labels map[string]string) *Engine {
	var res []*regexp.Regexp
	var ls []string
	for v, l := range labels {
		res, ls = append(res, regexp.MustCompile("(?i)"+regexp.QuoteMeta(v))), append(ls, l)
	}
	return New(store, append(DefaultDetectors(), NewLabelledBlockDetector(res, ls))...)
}

var insurance = map[string]string{"Maria Quill": "name", "Tom Quill": "name", "12 Harbor Lane": "address"}

// The model can tell the two people of an insurance document from the address.
func TestBlockedToken_Label(t *testing.T) {
	e := labelledEngine(openStoreWith(t), insurance)
	in := "Covered:\nMaria Quill\nTom Quill\n12 Harbor Lane\n"
	out := mustTokenize(t, e, in)
	m := regexp.MustCompile(`^Covered:\n(tok-blocked-name-[0-9a-f]{12})\n(tok-blocked-name-[0-9a-f]{12})\n(tok-blocked-address-[0-9a-f]{12})\n$`).FindStringSubmatch(out)
	if m == nil || m[1] == m[2] {
		t.Fatalf("sent as %q", out)
	}
	if back := e.Detokenize(out); back != in {
		t.Errorf("came back as %q", back)
	}
}

// The entry whose match is used gives the label, if it has one.
func TestBlockedToken_LabelOfTheMatchUsed(t *testing.T) {
	store := openStoreWith(t)
	e := New(store, append(DefaultDetectors(), NewLabelledBlockDetector(
		[]*regexp.Regexp{regexp.MustCompile("(?i)quill"), regexp.MustCompile("(?i)maria quill"), regexp.MustCompile(`Z-\d+`)}, []string{"", "name", "ticket"}))...)
	for in, want := range map[string]string{
		"Maria Quill": `^tok-blocked-name-[0-9a-f]{12}$`, "Ann Quill": `^Ann tok-blocked-[0-9a-f]{12}$`, "Z-4711": `^tok-blocked-ticket-[0-9a-f]{12}$`,
		"Maria%20Quill": `^tok-blocked-name-[0-9a-f]{12}$|^Maria%20tok-blocked-[0-9a-f]{12}$`,
		// In a host the name is kept by the domain and replaced afterwards.
		"quill.eu-west.edgekey.net": `^tok-blocked-[0-9a-f]{12}\.`,
	} {
		out := mustTokenize(t, e, in)
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("%q is sent as %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q came back as %q", in, back)
		}
	}
}

// Labels a detector or a hex digit could be read into. What was replaced
// stays, also with an entry for the label itself, which new ones then do not
// show.
func TestBlockedToken_LabelStaysWhole(t *testing.T) {
	for _, label := range []string{"face", "deed", "abcdefabcdef", "password", "token", "hash", "name", "host", "secret", "key", "abcdefghijklmnopqrst"} {
		e := labelledEngine(openStoreWith(t), map[string]string{"zorblax": label, "quill": label})
		in := "NTLM hash: zorblax\npassword=quill\napi_key: 'zorblax'\njane.roe@quill, http://zorblax/quill?token=zorblax"
		out := mustTokenize(t, e, in)
		if strings.Count(out, "tok-blocked-"+label+"-") < 5 {
			t.Errorf("%s: sent as %q", label, out)
		}
		if again := mustTokenize(t, e, out); again != out {
			t.Errorf("%s: replaced again:\n%q\n%q", label, out, again)
		}
		later := []*regexp.Regexp{regexp.MustCompile("(?i)zorblax"), regexp.MustCompile("(?i)quill"), regexp.MustCompile("(?i)widget"), regexp.MustCompile("(?i)" + label), regexp.MustCompile("[a-f]{3}")}
		e.SetDetectors(append(DefaultDetectors(), NewLabelledBlockDetector(later, []string{label, label, label, "", ""})))
		again := mustTokenize(t, e, out) // the word itself, in "NTLM hash:", is replaced
		for _, tok := range regexp.MustCompile(blockedShape).FindAllString(out, -1) {
			if strings.Count(again, tok) != strings.Count(out, tok) {
				t.Errorf("%s: replaced again after a rule for it:\n%q\n%q", label, out, again)
			}
		}
		if back := e.Detokenize(again); back != in {
			t.Errorf("%s: %q came back as %q after a rule for it", label, in, back)
		}
		if again := mustTokenize(t, e, "zorblax"); !strings.HasPrefix(again, "tok-blocked-"+label+"-") {
			t.Errorf("%s: zorblax has another placeholder now: %q", label, again)
		}
		if fresh := mustTokenize(t, e, "widget"); !shortBlockedRe.MatchString(fresh) {
			t.Errorf("%s: a new one shows the hidden word: %q", label, fresh)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%s: %q came back as %q", label, in, back)
		}
	}
}

// Every kind comes back from every kind of text, also after a restart and
// after a rule change.
func TestBlockedToken_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.db")
	writeStore(t, path, storedValue{"Zorblax", longBlocked, tokenstore.EntityCustomBlock})
	labels := map[string]string{"Zorblax": "", "Quill": "", "Harbor": "face", "Widget": "password"}
	forms := map[string]func(string) string{
		"plain":      func(s string) string { return "ask " + s + " today" },
		"glued":      func(s string) string { return "my" + s + "s and x" + s + "abc0123456789" },
		"JSON":       func(s string) string { return `{"user":"` + s + `","in":"{\"id\":\"` + s + `\"}"}` },
		"URL":        func(s string) string { return "https://example.org/a/" + s + "?next=%2Fu%2F" + s + "&q=" + s + "+x" },
		"path":       func(s string) string { return "/srv/" + s + "/" + s + "_2026.tar.gz" },
		"line break": func(s string) string { return `a\n` + s + `\nb` },
		"base64": func(s string) string {
			return "data: " + base64.StdEncoding.EncodeToString([]byte("the name is "+s+" here"))
		},
	}
	sent := map[string]string{}
	pass := func(when string, rules map[string]string) {
		store, err := tokenstore.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()
		e := labelledEngine(store, rules)
		for value := range labels {
			for name, form := range forms {
				in := form(value)
				out := mustTokenize(t, e, in)
				if strings.Contains(out, value) || strings.Contains(out, base64.StdEncoding.EncodeToString([]byte("the name is " + value))[:20]) {
					t.Errorf("%s, %s: sent as %q", when, name, out)
				}
				if back := e.Detokenize(out); back != in {
					t.Errorf("%s, %s: %q came back as %q", when, name, in, back)
				}
				if was, ok := sent[in]; ok && was != out {
					t.Errorf("%s, %s: sent as %q, and before as %q", when, name, out, was)
				}
				sent[in] = out
			}
		}
	}
	pass("first", labels)
	pass("after a restart", labels)
	pass("with other labels", map[string]string{"Zorblax": "name", "Quill": "name", "Harbor": "", "Widget": "street"})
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

// builtinLabelCases are texts in which the program itself replaces a value
// that has no kind of placeholder of its own.
var builtinLabelCases = []struct{ name, in, value, label string }{
	{"tenant", "zorblax.com https://zorblax.sharepoint.com/sites/x", "zorblax", "tenant"},
	{"host in a login link", "https://bob:Winter2024x@fileserver/x", "fileserver", "host"},
	{"range", "nmap -sn 10.1.0-255.1-254", "10.1.0-255.1-254", "network"},
	{"short MAC", "? at 0:50:56:0a:b:c on en0", "0:50:56:0a:b:c", "mac"},
	{"folded LDAP domain", "DC=target-admin,DC=target-corp,DC=com", "DC=target-admin,DC=target-corp,DC=com", "domain"},
	{"escaped number", "call +91%2098450%201234%35 now", "+91%2098450%201234%35", "number"},
	{"escaped MAC", "ether 00:50:56%3aa1%3ab2%3a%633", "00:50:56%3aa1%3ab2%3a%633", "mac"},
	{"base64", "data: aG9zdCBwb3J0YWwuYWNtZWNvcnAtZml4dHVyZS5jb20gaXM=", "aG9zdCBwb3J0YWwuYWNtZWNvcnAtZml4dHVyZS5jb20gaXM=", "encoded"},
	{"escaped name", `target-admin\.target-corp[.]com`, `target-admin\.target-corp[.]com`, "host"},
}

func TestBuiltinLabels(t *testing.T) {
	for _, c := range builtinLabelCases {
		if !strings.Contains(c.in, c.value) {
			t.Fatal(c.name)
		}
		// A new store, one of v1.0.0, and a block entry of the user for it.
		for when, want := range map[string]string{
			"new": "tok-blocked-" + c.label + `-[0-9a-f]{12}\b`, "v1.0.0": longBlocked, "entry": `tok-blocked-[0-9a-f]{12}\b`, "entry with a label": `tok-blocked-client-[0-9a-f]{12}\b`,
		} {
			store := openStoreWith(t)
			if when == "v1.0.0" {
				store = openStoreWith(t, storedValue{c.value, longBlocked, tokenstore.EntityCustomBlock})
			}
			var rules map[string]string
			if strings.HasPrefix(when, "entry") {
				rules = map[string]string{c.value: ""}
			}
			if when == "entry with a label" {
				rules[c.value] = "client"
			}
			e := labelledEngine(store, rules)
			out := mustTokenize(t, e, c.in)
			if !regexp.MustCompile(want).MatchString(out) || strings.Contains(out, c.value) {
				t.Errorf("%s, %s: sent as %q", c.name, when, out)
			}
			if back := e.Detokenize(out); back != c.in {
				t.Errorf("%s, %s: %q came back as %q", c.name, when, c.in, back)
			}
			if again := mustTokenize(t, e, c.in); again != out {
				t.Errorf("%s, %s: sent as %q, and then as %q", c.name, when, out, again)
			}
		}
	}
}

// A client's name at a provider found again in capitals, and a --domain value
// with dashes for its dots.
func TestBuiltinLabels_OtherForms(t *testing.T) {
	forced := map[string]bool{"acmecorp.com": true}
	e := New(openStoreWith(t), append(FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(forced), nil), NewDomainBackstop(forced))...)
	for in, want := range map[string]string{
		"zorblax.com https://zorblax.sharepoint.com/x and ZORBLAX": `and tok-blocked-tenant-[0-9a-f]{12}$`,
		"mx acmecorp-com.mail.protection.outlook.com":              `^mx tok-blocked-domain-[0-9a-f]{12}\.mail`,
	} {
		out := mustTokenize(t, e, in)
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("%q is sent as %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q came back as %q", in, back)
		}
	}
}
