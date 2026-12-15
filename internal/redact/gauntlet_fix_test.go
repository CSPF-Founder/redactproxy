package redact

import (
	"strings"
	"testing"
)

// TestEngine_GauntletFormsRedactedAndRestored: names with escaped dots
// (regex, sed, JSON), a /24 written as a wildcard, NetNTLM responses and
// crypt(3) hashes are replaced on the way out and restored exactly.
func TestEngine_GauntletFormsRedactedAndRestored(t *testing.T) {
	cases := []struct{ in, gone string }{
		{`grep -E 'portal\.acmecorp-fixture\.com' access.log`, "acmecorp"},
		{`sed 's/81\.23\.45\.67/X/' hosts`, "81\\.23\\.45"},
		{`{"cmd": "grep -E 'acmecorp-fixture\\.com' x"}`, "acmecorp"},
		{`grep -E 'portal\.acmecorp-fixture\.com|81\.23\.45\.67' log`, "acmecorp"},
		{"nmap 81.23.45.* -p22", "81.23.45"},
		{"targets: 10.20.30.* and 10.20.30.5", "10.20.30"},
		{"[SMB] NTLMv2-SSP Hash     : bob::ZORBLAX:1122334455667788:9F8E7D6C5B4A39281706F5E4D3C2B1A0:0101000000000000C0653150DE09D2010A2B3C4D5E6F7A8B0000000002000800", "9F8E7D6C5B4A"},
		{"bob::ZORBLAX:95ACA8C5AD3B4B1B0B1F4C3E8D1A2B3C4D5E6F708192A3B4:95ACA8C5AD3B4B1B0B1F4C3E8D1A2B3C4D5E6F708192A3B5:1122334455667788", "95ACA8C5AD3B"},
		{"INSERT INTO users VALUES (1,'jdoe','$2b$12$KIXQJjK5lW8xOq6vYb0sE.9T1cZ3nR7pL2mQ4wX6yU8iO0aS2dF4G');", "KIXQJjK5"},
		{"root:$6$rounds=5000$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuv:19000:0:99999:7:::", "abcdefghijklmnop"},
		{"$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG", "RdescudvJCsgt"},
	}
	for _, c := range cases {
		e, _ := newCorpusEngine(t)
		out, err := e.Tokenize(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, c.gone) {
			t.Errorf("LEAK %q: %q", c.gone, out)
		}
		if back := e.Detokenize(out); back != c.in {
			t.Errorf("round trip:\n  in:   %q\n  out:  %q\n  back: %q", c.in, out, back)
		}
		if again, _ := e.Tokenize(c.in); again != out {
			t.Errorf("second Tokenize differs: %q vs %q", again, out)
		}
	}
	// Left alone: a version pin, code with an escaped dot, a git SHA.
	for _, in := range []string{`pip install "requests==2.31.0.*"`, `re.compile(r"\d+\.\d+")`, `os\.path\.join`} {
		e, _ := newCorpusEngine(t)
		if out, _ := e.Tokenize(in); out != in {
			t.Errorf("changed: %q -> %q", in, out)
		}
	}
}
