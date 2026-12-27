package redact

import (
	"encoding/base64"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// blockEngine has the block entries of rules, by label.
func blockEngine(t testing.TB, store *tokenstore.Store, rules ...[2]string) *Engine {
	t.Helper()
	var patterns []*regexp.Regexp
	var labels []string
	for _, r := range rules {
		patterns = append(patterns, regexp.MustCompile("(?i)"+strings.ReplaceAll(regexp.QuoteMeta(r[1]), " ", `\s+`)))
		labels = append(labels, r[0])
	}
	return New(store, append([]Detector{NewLabelledBlockDetector(patterns, labels)}, DefaultDetectors()...)...)
}

// Another match that covers a part of a block entry's match leaves nothing of
// either. want is how the last text is sent, with <hex> for the hex digits.
func TestBlockEntry_CutByAnotherMatch(t *testing.T) {
	name := func(v string) [2]string { return [2]string{"name", v} }
	hexRe := regexp.MustCompile(`[0-9a-f]{12,}`)
	for _, c := range []struct {
		about string
		rules [][2]string
		texts []string
		want  string
	}{
		{"user after \\n", [][2]string{name("Maria Quill")}, []string{`-u 'ACMEBANK\nmaria'`, `{"t":"x\nMaria Quill"}`}, `{"t":"x\ntok-blocked-name-<hex>"}`},
		{"user after \\t", [][2]string{name("Tom Quill")}, []string{`-u 'ACMEBANK\ttom'`, `{"t":"x\tTom Quill"}`}, `{"t":"x\ttok-blocked-name-<hex>"}`},
		{"user after \\r", [][2]string{name("Rob Harlow")}, []string{`-u 'ACMEBANK\rrob'`, `{"t":"x\rRob Harlow"}`}, `{"t":"x\rtok-blocked-name-<hex>"}`},
		{"escaped twice", [][2]string{name("Maria Quill")}, []string{`-u 'ACMEBANK\nmaria'`, `{"t":"x\\nMaria Quill"}`}, `{"t":"x\\ntok-blocked-name-<hex>"}`},
		{"the entry alone", [][2]string{name("Maria")}, []string{`-u 'ACMEBANK\nmaria'`, `{"t":"x\nMaria"}`}, `{"t":"x\ntok-blocked-name-<hex>"}`},
		{"after a blocked domain", [][2]string{{"", "widgetcorp"}, name("Tom Quill")}, []string{`WIDGETCORP\ntom quill.`, `x: \nTom Quill`}, `x: \ntok-blocked-name-<hex>`},
		{"mail name", [][2]string{name("Maria Quill")}, []string{`mail jane.maria@acmebank.com`, `user jane.maria Quill`}, `user tok-blocked-name-<hex>`},
		{"address before", [][2]string{{"address", "9 Harlow Street"}}, []string{`10.4.4.9 Harlow Street`}, `tok-blocked-address-<hex>`},
		{"phone before", [][2]string{{"", "4567 Harlow"}}, []string{`call (212) 736-4567 Harlow now`}, `call tok-blocked-<hex> now`},
		{"password before", [][2]string{{"address", "Harlow Street 9"}}, []string{`password: Harbor!Harlow`, `see Harbor!Harlow Street 9`}, `see tok-blocked-address-<hex>`},
		{"two entries", [][2]string{name("Maria Quill"), {"", "Quill Harlow"}}, []string{`to Maria Quill Harlow.`}, `to tok-blocked-name-<hex>.`},
		{"a chain", [][2]string{name("Maria Quill")}, []string{`mail jane.maria@acmebank.com`, `quill@acmebank.com jane.maria quill@acmebank.com x`}, `user-<hex>@tok<hex>.com tok-blocked-name-<hex> x`},
		{"covered by an email", [][2]string{name("quill")}, []string{`mail maria.quill@acmebank.com`}, `mail user-<hex>@tok<hex>.com`},
		{"covered by a host", [][2]string{{"", "acmebank"}}, []string{`{"t":"x\nacmebank.com"}`}, `{"t":"x\ntok<hex>.com"}`},
	} {
		t.Run(c.about, func(t *testing.T) {
			e := blockEngine(t, openStoreWith(t), c.rules...)
			var sent string
			for _, text := range c.texts {
				var err error
				if sent, err = e.Tokenize(text); err != nil {
					t.Fatal(err)
				}
				if back := e.Detokenize(sent); back != text {
					t.Errorf("%q came back as %q", text, back)
				}
				if again, _ := e.Tokenize(sent); again != sent {
					t.Errorf("%q sent again as %q", sent, again)
				}
			}
			if got := hexRe.ReplaceAllString(sent, "<hex>"); got != c.want {
				t.Errorf("sent %q, not %q", got, c.want)
			}
		})
	}
}

// The same where the entry starts first, and for the finds of other passes.
func TestBlockEntry_CutsAnotherMatch(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("host vpn.acmebank.com user jane.roe@acmebank.com"))
	for _, c := range []struct{ rule, text, want string }{
		{"Harlow 10", "at Harlow 10.4.4.9 now", "at tok-blocked-name-<hex> now"},
		{"Quill maria", "to Quill maria.roe@acmebank.com now", "to tok-blocked-name-<hex> now"},
		{"Quill " + encoded[:5], "x Quill " + encoded + " y", "x tok-blocked-name-<hex> y"},
		{encoded[len(encoded)-5:] + " Quill", "x " + encoded + " Quill y", "x tok-blocked-name-<hex> y"},
		{"Quill www.acme", "x Quill www.acmebank.com.edgekey.net y", "x tok-blocked-name-<hex>.edgekey.net y"}, // edgekey.net is public
		{"edgekey.net Quill", "x www.acmebank.com.edgekey.net Quill y", "x www.tok<hex>.com.tok-blocked-name-<hex> y"},
		{"Quill acme", "x Quill acmebank[.]com y", "x tok-blocked-name-<hex> y"},
		{"com Quill", `x vpn\.acmebank\.com Quill y`, "x tok-blocked-name-<hex> y"},
		{"local Quill", "x DC=acmebank,DC=local Quill y", "x tok-blocked-name-<hex> y"},
	} {
		e := blockEngine(t, openStoreWith(t), [2]string{"name", c.rule})
		e.SetDetectors(append(slices.Clone(*e.detectors.Load()), NewDomainBackstop(map[string]bool{"acmebank.com": true})))
		sent, err := e.Tokenize(c.text)
		if err != nil {
			t.Fatal(err)
		}
		if got := regexp.MustCompile(`[0-9a-f]{12,}`).ReplaceAllString(sent, "<hex>"); got != c.want {
			t.Errorf("%q: %q sent as %q", c.rule, c.text, got)
		}
		if back := e.Detokenize(sent); back != c.text {
			t.Errorf("%q came back as %q", c.text, back)
		}
	}
}

// Find, which checks the system prompt, reports what Tokenize replaces.
func TestBlockEntry_CutByAnotherMatch_Find(t *testing.T) {
	e := blockEngine(t, openStoreWith(t), [2]string{"address", "9 Harlow Street"})
	found, err := e.Find("at 10.4.4.9 Harlow Street")
	if err != nil || len(found) != 1 || found[0].Value != "10.4.4.9 Harlow Street" {
		t.Errorf("%v %+v", err, found)
	}
}

// Block entries and other values that overlap in part, in any order and with
// escapes between them: nothing of a blocked value is left, and all comes
// back as written.
func TestBlockEntry_OverlapsRandom(t *testing.T) {
	rules := [][2]string{{"name", "Maria Quill"}, {"name", "Tom Quill"}, {"", "Rob Harlow"}, {"address", "9 Harlow Street"},
		{"", "4567 Harlow"}, {"address", "Harlow Street 9"}, {"company", "Quill Zorblax"}, {"", "widgetcorp"}, {"", "Harlow 10"}, {"", "Quill vpn"}, {"", "com Quill"}}
	// Every word that is in a blocked value and nowhere else in the texts.
	secret := []string{"quill", "maria", "harlow", "zorblax", "widgetcorp", "street", "10.4.4", "harbor!", "acmebank.com", "acmebank[", `acmebank\`}
	logins := []string{`-u 'ACMEBANK\nmaria'`, `-u 'ACMEBANK\ttom'`, `-u 'ACMEBANK\rrob'`, `WIDGETCORP\ntom quill.`}
	others := []string{ // the values below that are found only once known
		`mail jane.maria@acmebank.com`, `mail rob.harlow@acmebank.com`, `password: Harbor!Harlow`, `password: Zorblax77!Maria`}
	values := []string{"Maria Quill", "maria quill", "Tom Quill", "Rob Harlow", "9 Harlow Street", "10.4.4.9 Harlow Street", "10.4.4.9",
		"(212) 736-4567 Harlow", "4567 Harlow Street 9", "Harlow Street 9", "Harbor!Harlow Street 9", "Harbor!Harlow", "jane.maria Quill",
		"jane.maria@acmebank.com", "rob.harlow@acmebank.com", "Maria Quill Zorblax", "Tom Quill Zorblax", "Zorblax77!Maria Quill",
		"vpn.acmebank.com", "Quill Zorblax", "widgetcorp", "maria.quill@acmebank.com",
		"Harlow 10.4.4.9", "Quill vpn.acmebank.com", "vpn[.]acmebank[.]com Quill", `Quill vpn\.acmebank\.com`}
	between := []string{" ", " ", `\n`, `\t`, `\r`, `\\n`, "\n", ", ", `": "`, `\n `, " x ", "/", "="}

	seed := rand.Int63()
	rng := rand.New(rand.NewSource(seed))
	engines, texts := 60, 60
	if testing.Short() {
		engines = 10
	}
	for range engines {
		e := blockEngine(t, openStoreWith(t), rules...)
		learn := append(others[:len(others):len(others)], logins[:rng.Intn(len(logins)+1)]...)
		for _, i := range rng.Perm(len(learn)) {
			if _, err := e.Tokenize(learn[i]); err != nil {
				t.Fatal(err)
			}
		}
		for range texts {
			var b strings.Builder
			for range 1 + rng.Intn(5) {
				b.WriteString(between[rng.Intn(len(between))] + values[rng.Intn(len(values))])
			}
			text := b.String()
			sent, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if back := e.Detokenize(sent); back != text {
				t.Fatalf("seed %d: %q\nsent      %q\ncame back %q", seed, text, sent, back)
			}
			if again, err := e.Tokenize(sent); err != nil || again != sent {
				t.Fatalf("seed %d: %q sent again as %q (%v)", seed, sent, again, err)
			}
			for _, s := range secret {
				if strings.Contains(strings.ToLower(sent), s) {
					t.Fatalf("seed %d: %q is left\nof   %q\nsent %q", seed, s, text, sent)
				}
			}
		}
	}
}

// A value replaced together with a block entry is known on its own as well,
// as if it had been replaced alone.
func TestBlockEntry_CutValueIsKnown(t *testing.T) {
	for _, c := range []struct {
		rule   string
		texts  []string
		hidden string // from the last text
	}{
		{"Acme Bank", []string{`password=Zorb77!Acme bank host ok; then try Zorb77!Acme`}, "Zorb77"},
		{"Harlow Street", []string{`password: Harbor!Harlow Street 9`, `sshpass Harbor!Harlow`}, "Harbor"},
		{"Harlow 10", []string{`Harlow 10.4.4.9`, `scan_10_4_4_7.txt`}, "10_4_4"},
		{"com Quill", []string{`acmebank.cl`, `acmebank.onmicrosoft.com Quill`, `see acmebank`}, "acmebank"},
		{"9 Harlow", []string{`10.4.4.9 Harlow`, `scan_10_4_4_7.txt`}, "10_4_4"},
	} {
		e := blockEngine(t, openStoreWith(t), [2]string{"", c.rule})
		var sent string
		for _, text := range c.texts {
			var err error
			if sent, err = e.Tokenize(text); err != nil {
				t.Fatal(err)
			}
			if back := e.Detokenize(sent); back != text {
				t.Errorf("%q came back as %q", text, back)
			}
		}
		if strings.Contains(sent, c.hidden) {
			t.Errorf("%q: %q sent as %q", c.rule, c.texts, sent)
		}
	}
}

// In a login the letter after the "\" is the user's, unless the entry goes on
// behind the login.
func TestBlockEntry_LoginAfterDomain(t *testing.T) {
	hexRe := regexp.MustCompile(`[0-9a-f]{12,}`)
	for _, c := range []struct{ rule, login, then, want string }{
		{"harlow", `SMB 10.4.4.9 445 DC01 [+] ACMEBANK\tharlow:Zorb77!x (Pwn3d!)`, `user tharlow logged in`, `user account-<hex> logged in`},
		{"quill", `SMB 10.4.4.9 445 DC01 [+] ACMEBANK\rquill:Zorb77!x (Pwn3d!)`, `ACMEBANK\rquill`, `addomain-<hex>\account-<hex>`},
		{"smith", `-u 'ACMEBANK\nsmith'`, `{"t":"x\nSmith"}`, `{"t":"x\ntok-blocked-name-<hex>"}`},
		{"maria quill", `-u 'ACMEBANK\nmaria'`, `ACMEBANK\nMaria Quill`, `addomain-<hex>\ntok-blocked-name-<hex>`},
	} {
		e := blockEngine(t, openStoreWith(t), [2]string{"name", c.rule})
		first, err := e.Tokenize(c.login)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(first, `\account-`) {
			t.Errorf("%q sent as %q", c.login, first)
		}
		sent, err := e.Tokenize(c.then)
		if err != nil {
			t.Fatal(err)
		}
		if got := hexRe.ReplaceAllString(sent, "<hex>"); got != c.want {
			t.Errorf("%q sent as %q, not %q", c.then, got, c.want)
		}
		if e.Detokenize(first) != c.login || e.Detokenize(sent) != c.then {
			t.Errorf("%q or %q does not come back", c.login, c.then)
		}
	}
}

// A name for a later pass that holds a placeholder, or is allowed, is not
// replaced with the entry that cuts it.
func TestBlockEntry_CutsNameOfLaterPass(t *testing.T) {
	for _, c := range []struct{ rule, before, text, back, want string }{
		{"Quill vpn", `vpn[.]acmebank[.]com`, `Quill vpn[.]TOK[.]com`, `Quill vpn[.]acmebank[.]com`, ""},
		{"Quill vpn", `vpn\.acmebank\.com`, `Quill vpn\.TOK\.com`, `Quill vpn\.acmebank\.com`, ""},
		{"com Quill", `DC=acmebank,DC=com`, `DC=TOK,DC=com Quill`, `DC=acmebank,DC=com Quill`, ""},
		{"com Quill", "", `see allowed[.]com Quill`, `see allowed[.]com Quill`, `see allowed[.]tok-blocked-<hex>`},
	} {
		e := blockEngine(t, openStoreWith(t), [2]string{"", c.rule})
		e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^allowed\.com$`)})
		before, err := e.Tokenize(c.before)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Replace(c.text, "TOK", regexp.MustCompile(`tok[0-9a-f]{16}|$`).FindString(before), 1)
		sent, err := e.Tokenize(text)
		if err != nil {
			t.Fatal(err)
		}
		if back := e.Detokenize(sent); back != c.back {
			t.Errorf("%q sent as %q, came back as %q", text, sent, back)
		}
		if got := regexp.MustCompile(`[0-9a-f]{12,}`).ReplaceAllString(sent, "<hex>"); c.want != "" && got != c.want {
			t.Errorf("%q sent as %q", text, got)
		}
	}
}

// An entry that cuts a known address: the address keeps its placeholder, and
// comes back whole.
func TestBlockEntry_CutsKnownAddress(t *testing.T) {
	for _, rule := range []string{"quill@acmebank.com", "quill@acmebank", "quill@acme"} {
		e := blockEngine(t, openStoreWith(t), [2]string{"", rule})
		for _, text := range []string{`mail maria.quill@acmebank.com`, `cat maria.quill@acmebank.com.log`, `cat maria.quill@acmebank.com_2024`,
			`ssh git@maria.quill@acmebank.com`, `admin@maria.quill@acmebank.com`, `10.4.4.9-maria.quill@acmebank.com`} {
			sent, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if back := e.Detokenize(sent); back != text {
				t.Errorf("%q: %q sent as %q, came back as %q", rule, text, sent, back)
			}
			if strings.Contains(sent, "quill") || strings.Contains(sent, "acmebank") {
				t.Errorf("%q: %q sent as %q", rule, text, sent)
			}
		}
	}
}
