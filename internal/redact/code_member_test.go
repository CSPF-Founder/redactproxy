package redact

import (
	"strings"
	"testing"
)

func TestDomain_CodeMembersLeftReadable(t *testing.T) {
	runLeakCases(t, same(
		`log.info("x")`, "logger.info(msg)", "self.logger.info(msg)", "console.info(x)",
		"if errors.Is(err, io.EOF) {", "p.Internal = true", "r.mu.Lock()", "defer r.mu", "e.to = x", "p.To.Reg = r", "prog.To = x",
	))
}

func TestDomain_LooksLikeCodeButIsAHost(t *testing.T) {
	var cases []leakCase
	for in, secret := range map[string]string{
		"visit acmecorpfix.Com":                 "acmecorpfix",
		"host dc01.acmecorpfix.Local":           "acmecorpfix",
		"host DC01.ACMECORPFIX.LOCAL":           "ACMECORPFIX",
		"https://acmecorpfix.Com/":              "acmecorpfix",
		"https://acmecorpfix.Bank/":             "acmecorpfix",
		"mail bob@acmecorpfix.Bank":             "acmecorpfix",
		"open acmecorpfix.Bank/login":           "acmecorpfix",
		"open acmecorpfix.Bank:8443":            "acmecorpfix",
		"visit acmecorpfix.De":                  "acmecorpfix",
		"visit acmecorpfix.bank":                "acmecorpfix",
		"visit ACMECORPFIX.BANK":                "ACMECORPFIX",
		"visit Acmecorpfix.Bank":                "cmecorpfix",
		"acmecorpfix.info is up":                "acmecorpfix",
		"see https://q.bank/x":                  "q.bank",
		"acmecorpfix.bank and acmecorpfix.Bank": "acmecorpfix",
	} {
		cases = append(cases, leakCase{name: in, in: in, gone: []string{secret}})
	}
	for _, c := range cases {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, c.gone[0]) {
			t.Errorf("%q sent as %q", c.in, out)
		}
		if back := e.Detokenize(out); !strings.EqualFold(back, c.in) {
			t.Errorf("%q restored as %q", c.in, back)
		}
	}
	// Known from another message, in either order.
	e, _ := newTestEngine(t)
	const later = "visit acmecorpfix.Bank"
	if out, _ := e.Tokenize(later); out != later {
		t.Fatalf("got %q", out)
	}
	if _, err := e.Tokenize("https://acmecorpfix.bank/"); err != nil {
		t.Fatal(err)
	}
	if out, _ := e.Tokenize(later); strings.Contains(out, "acmecorpfix") {
		t.Errorf("known domain sent: %q", out)
	}
}
