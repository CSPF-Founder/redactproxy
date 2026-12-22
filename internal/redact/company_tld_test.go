package redact

import "testing"

func TestCompanyTLD_NameWithColonOrQuery(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"in, colon", "acmecorpfixture.in: 10.1.2.3", []string{"acmecorpfixture"}, nil},
		{"ai, colon", "acmecorpfixture.ai: up", []string{"acmecorpfixture"}, nil},
		{"in, query", "acmecorpfixture.in?id=4", []string{"acmecorpfixture"}, nil},
		{"in, end of line", "acmecorpfixture.in:\n  ok", []string{"acmecorpfixture"}, nil},
	})
	runLeakCases(t, same("UsernameCheck.do?username=x", "For Login.do: GET", "notes.md:12:", "main.rs: ok",
		"main.cc: In function", "libssl.so: cannot open", "configure.in: No such file", "template.in:12: x", "notes.md?raw=1", "open logo.ai"))
}
