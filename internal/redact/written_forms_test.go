package redact

import (
	"strings"
	"testing"
)

// writtenForms are ways a model writes a placeholder, applied to the real
// text as well: what comes back must be the real text in the same form.
var writtenForms = []struct {
	name string
	f    func(string) string
}{
	{"capitals", strings.ToUpper},
	{"defanged", func(s string) string { return strings.ReplaceAll(s, ".", "[.]") }},
	{"defanged, words", func(s string) string { return strings.ReplaceAll(s, ".", "[dot]") }},
	{"defanged, last dot", func(s string) string { i := strings.LastIndexByte(s, '.'); return s[:i] + "[.]" + s[i+1:] }},
	{"defanged email", func(s string) string { return strings.NewReplacer(".", "[.]", "@", "[@]").Replace(s) }},
	{"defanged capitals", func(s string) string { return strings.ToUpper(strings.ReplaceAll(s, ".", "[.]")) }},
	{"escaped", func(s string) string { return strings.ReplaceAll(s, ".", `\.`) }},
}

func TestPlaceholderInAnotherForm(t *testing.T) {
	for _, real := range []string{"acmebank.com", "dc01.acmebank.com", "jane@acmebank.com", "10.1.2.61", "acmebank.co.uk", "krb.acmebank.corp", "roe@mail.acmebank.org"} {
		for _, f := range writtenForms {
			for _, around := range []string{"%", "kinit %", "HTTP/%@X", "hxxps://%/a", "(%)", "a %, b", "\"%\"", "_%_"} {
				e, _ := newTestEngine(t)
				tok, err := e.Tokenize(real)
				if err != nil || tok == real {
					t.Fatalf("%q: %q, %v", real, tok, err)
				}
				wrap := func(s string) string { return strings.Replace(around, "%", s, 1) }
				written, want := wrap(f.f(tok)), wrap(f.f(real))
				got := e.Detokenize(written)
				if got != want {
					t.Errorf("%s: %q restored to %q, want %q", f.name, written, got, want)
				}
				// The agent sends that back as history: it must be hidden.
				again, err := e.Tokenize(want)
				if err != nil || strings.Contains(strings.ToLower(again), "acmebank") || strings.Contains(again, "10[.]1") || strings.Contains(again, "10[dot]1") || strings.Contains(again, "jane") {
					t.Errorf("%s: %q is sent as %q, %v", f.name, want, again, err)
				}
			}
		}
	}
	e, _ := newTestEngine(t)
	for _, s := range []string{"TOK0123456789ABCDEF.COM", "TOK1A2B", "USER-0123456789AB", "TOKEN.COM", "tok0123456789abcdef[.]com", "198[.]18[.]99[.]1", "a[198]", "x[.]y"} {
		if got := e.Detokenize(s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
	runLeakCases(t, same("^www[.]github[.]com$", "[.]txt", "a[.]b", "file[.]name", "x[dot]product", `[^.]+[.](js|ts)`, "1[.]2[.]3"))
}
