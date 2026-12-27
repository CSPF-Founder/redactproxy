package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// labelTest is an engagement in a folder of its own.
type labelTest struct {
	t       *testing.T
	dataDir string
}

func newLabelTest(t *testing.T) labelTest {
	homeWithEngagement(t, "label-test")
	t.Chdir(t.TempDir())
	return labelTest{t, t.TempDir()}
}

func (l labelTest) block(args ...string) (string, error) {
	var err error
	out := captureStdout(l.t, func() {
		err = runRules(append([]string{"block", "--engagement", "label-test", "--data-dir", l.dataDir}, args...))
	})
	return out, err
}

func (l labelTest) mustBlock(args ...string) string {
	l.t.Helper()
	out, err := l.block(args...)
	if err != nil {
		l.t.Fatal(err)
	}
	return out
}

func (l labelTest) config() *rules.Config {
	path, err := rulesPathFor(l.dataDir, "label-test")
	if err != nil {
		l.t.Fatal(err)
	}
	return loadRulesTestConfig(l.t, path)
}

// request is what one request with the text sends, and what comes back.
func (l labelTest) request(text string) (sent, back string) {
	l.t.Helper()
	compiled, err := l.config().Compile()
	if err != nil {
		l.t.Fatal(err)
	}
	path, err := tokensDBPathFor(l.dataDir, "label-test")
	if err != nil {
		l.t.Fatal(err)
	}
	store, err := tokenstore.Open(path)
	if err != nil {
		l.t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	e := redact.New(store, buildDetectors(compiled)...)
	if sent, err = e.Tokenize(text); err != nil {
		l.t.Fatal(err)
	}
	return sent, e.Detokenize(sent)
}

// Three rules without a label whose values have placeholders: each gets a
// label, and the printed commands give the values new placeholders with it.
func TestLabel_ForRulesInUse(t *testing.T) {
	l := newLabelTest(t)
	for _, v := range []string{"Maria Quill", "Tom Quill", "12 Harbor Lane"} {
		l.mustBlock(v)
	}
	text := "Maria Quill\nTom Quill\nMARIA QUILL\n12 Harbor Lane"
	before, _ := l.request(text)
	if strings.Contains(before, "name") {
		t.Fatalf("a label without --label: %q", before)
	}
	out := l.mustBlock("--label", "Name", "Maria Quill") + l.mustBlock("--label", "name", "tom quill") + l.mustBlock("--label", "address", "12 Harbor Lane")
	if after, _ := l.request(text); after != before {
		t.Errorf("a value got a second placeholder:\n%q\n%q", before, after)
	}
	if !strings.Contains(out, "sent to the provider") {
		t.Errorf("not said that the label is sent:\n%s", out)
	}
	commands := regexp.MustCompile(`(?m)^ +redactproxy tokens remove --engagement label-test --data-dir (\S+) "(.+)"$`).FindAllStringSubmatch(out, -1)
	if len(commands) != 4 {
		t.Fatalf("not one command for each spelling:\n%s", out)
	}
	for _, m := range commands {
		captureStdout(t, func() {
			if err := runTokens([]string{"remove", "--engagement", "label-test", "--data-dir", m[1], m[2]}); err != nil {
				t.Fatal(err)
			}
		})
	}
	sent, back := l.request(text)
	if !regexp.MustCompile(`^(tok-blocked-name-[0-9a-f]{12}\n){3}tok-blocked-address-[0-9a-f]{12}$`).MatchString(sent) || back != text {
		t.Errorf("sent as %q, came back as %q", sent, back)
	}
	if n := len(l.config().Block); n != 3 {
		t.Errorf("%d entries", n)
	}
	if again := l.mustBlock("--label", "name", "Maria Quill"); strings.Contains(again, "tokens remove") || !strings.Contains(again, "nothing to do") {
		t.Errorf("the same label again:\n%s", again)
	}
}

// A value that no shell takes as it is, is named by its placeholder.
func TestLabel_CommandForOddValue(t *testing.T) {
	l := newLabelTest(t)
	l.mustBlock("Qu$ll`x")
	sent, _ := l.request("Qu$ll`x")
	if out := l.mustBlock("--label", "name", "Qu$ll`x"); !strings.Contains(out, " "+sent+"\n") {
		t.Errorf("%s", out)
	}
}

func TestLabel_ProxyRunning(t *testing.T) {
	l := newLabelTest(t)
	l.mustBlock("Maria Quill")
	l.request("Maria Quill")
	path, _ := tokensDBPathFor(l.dataDir, "label-test")
	store, err := tokenstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if out := l.mustBlock("--label", "name", "Maria Quill"); !strings.Contains(out, "remove Maria Quill") || !strings.Contains(out, "The proxy is running") {
		t.Errorf("%s", out)
	}
	if got := l.config().Block[0].Label; got != "name" {
		t.Errorf("label %q", got)
	}
}

func TestLabel_Refused(t *testing.T) {
	l := newLabelTest(t)
	l.mustBlock("quill")
	l.mustBlock("--domain", "acmebank.com")
	for name, args := range map[string][]string{
		"one letter":       {"--label", "a", "90417"},
		"too long":         {"--label", "abcdefghijklmnopqrstu", "90417"},
		"empty":            {"--label", "", "90417"},
		"digits":           {"--label", "zip4", "90417"},
		"two words":        {"--label", "zip-code", "90417"},
		"not a-z":          {"--label", "größe", "90417"},
		"the value":        {"--label", "Zorblax", "zorblax"},
		"part of it":       {"--label", "maria", "Maria Lane"},
		"joined":           {"--label", "marialane", "Maria Lane"},
		"holds it":         {"--label", "zorblaxname", "Zorblax"},
		"another entry":    {"--label", "quill", "90417"},
		"holds another":    {"--label", "tomquill", "90417"},
		"regex matches it": {"--label", "name", "--regex", "[a-z]{4}"},
		"part of a regex":  {"--label", "customer", "--regex", `customer-\d+`},
		"with --domain":    {"--label", "client", "--domain", "zorblax.com"},
		"a domain entry":   {"--label", "client", "acmebank.com"},
	} {
		before := l.config()
		if out, err := l.block(args...); err == nil {
			t.Errorf("%s: taken: %s", name, out)
		}
		if after := l.config(); len(after.Block) != len(before.Block) {
			t.Errorf("%s: an entry was added", name)
		}
	}
	err := runRules([]string{"allow", "--engagement", "label-test", "--data-dir", l.dataDir, "--label", "name", "Maria"})
	if err == nil || !strings.Contains(err.Error(), "--label") {
		t.Errorf("allow --label: %v", err)
	}
}

func TestLabel_ShowAndValidate(t *testing.T) {
	l := newLabelTest(t)
	l.mustBlock("--label", "ticket", "--regex", "--note", "ticket numbers", `Z-\d+`)
	if sent, back := l.request("see Z-4711"); !strings.HasPrefix(sent, "see tok-blocked-ticket-") || back != "see Z-4711" {
		t.Errorf("sent as %q", sent)
	}
	run := func(command string) (out string, err error) {
		out = captureStdout(t, func() {
			err = runRules([]string{command, "--engagement", "label-test", "--data-dir", l.dataDir})
		})
		return out, err
	}
	if err := os.MkdirAll(filepath.Join(l.dataDir, "engagements", "label-test"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := run("show"); err != nil || !strings.Contains(out, `"Z-\\d+"  label: ticket  (ticket numbers)`) {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := run("validate"); err != nil || strings.Contains(out, "WARNING") {
		t.Errorf("%v\n%s", err, out)
	}
	l.mustBlock("ticket")
	if out, err := run("validate"); err != nil || !strings.Contains(out, `WARNING: the label "ticket"`) {
		t.Errorf("%v\n%s", err, out)
	}
	if sent, _ := l.request("see Z-4712"); strings.Contains(sent, "ticket") {
		t.Errorf("the label is hidden by a rule, and sent: %q", sent)
	}
	path, _ := rulesPathFor(l.dataDir, "label-test")
	for _, bad := range []string{
		`{"block":[{"value":"zorblax","label":"a b"}]}`, `{"block":[{"value":"zorblax","label":"zorblax"}]}`,
		`{"block":[{"value":"acmebank.com","is_domain":true,"label":"client"}]}`, `{"allow":[{"value":"zorblax","label":"name"}]}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := run("validate"); err == nil {
			t.Errorf("%s is valid: %s", bad, out)
		}
	}
	if err := os.WriteFile(path, []byte(`{"block":[{"value":"zorblax","label":"Client"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if sent, _ := l.request("zorblax"); !strings.HasPrefix(sent, "tok-blocked-client-") {
		t.Errorf("a label in capitals in the file: %q", sent)
	}
}
