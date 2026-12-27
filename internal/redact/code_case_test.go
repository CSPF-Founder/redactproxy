package redact

import (
	"regexp"
	"strings"
	"testing"
)

// A name in code that has the form of a domain is hidden, and comes back in
// the letters it was written in.
func TestDomain_NamesInCodeKeepTheirCase(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, in := range []string{"const x = currentTarget.id;", "el.parentNode.re", "b.closeOnce.Do(func() {", "tok := Config.Info + config.Info", "x := flags.App; y := d.Dev", "Agda.Builtin.IO", `{"a":"currentTarget.id"}`, "42:const x = currentTarget.id;"} {
		out := mustTokenize(t, e, in)
		if out == in {
			t.Errorf("%q is sent", in)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q -> %q restored to %q", in, out, back)
		}
		if again := mustTokenize(t, e, out); again != out {
			t.Errorf("%q changes to %q when sent again", out, again)
		}
	}
}

// All spellings of a host share one placeholder.
func TestDomain_OnePlaceholderForAHost(t *testing.T) {
	for _, spellings := range [][]string{{"acmebank.com", "AcmeBank.com", "ACMEBANK.COM", "acmeBank.Com"}, {"acmebank.co.in", "AcmeBank.co.in"}, {"acmebank.local", "ACMEBANK.LOCAL"}, {"acmebank.io", "AcmeBank.io", "ACMEBANK.IO"}, {"ACMEBANK.ID", "acmebank.id"}, {"portal.acmebank.app", "PORTAL.ACMEBANK.APP"}, {"https://acmebank.id/x", "https://AcmeBank.id/x"}} {
		e, _ := newTestEngine(t)
		want := ""
		for _, s := range spellings {
			label := regexp.MustCompile(`tok[0-9a-f]{16}`).FindString(mustTokenize(t, e, "see "+s))
			if want == "" {
				want = label
			}
			if label == "" || label != want {
				t.Errorf("%q has the placeholder %q, not %q", s, label, want)
			}
		}
	}
}

// What asks for a known domain finds one that was seen with capitals only.
func TestDomain_KnownBySmallLetters(t *testing.T) {
	e, _ := newTestEngine(t)
	mustTokenize(t, e, "x = AcmeBank.id")
	for _, in := range []string{"https://acmebank.sharepoint.com/", "/loot/acmebank.id/x", "acmebank.id"} {
		if out := mustTokenize(t, e, in); strings.Contains(out, "acmebank") {
			t.Errorf("%q -> %q", in, out)
		}
	}
}
