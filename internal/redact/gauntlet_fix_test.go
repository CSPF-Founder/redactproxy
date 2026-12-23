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
		// A labelled value with escaped dots is the label's, whole: the
		// escaped-dot step used to turn it into a token first, so the
		// password restored as that token.
		{`password=foo\.bar`, "foo"},
		{`DB_PASS=Hunter2\.acmecorp-fixture\.com x`, "Hunter2"},
		// Cracked passwords after the hash (hashcat --show, potfile).
		{"bob::ZORBLAX:1122334455667788:9F8E7D6C5B4A39281706F5E4D3C2B1A0:0101000000000000C0653150DE09D2010A2B3C4D5E6F7A8B0000000002000800:Summer2024!", "Summer2024"},
		{"$2b$12$KIXQJjK5lW8xOq6vYb0sE.9T1cZ3nR7pL2mQ4wX6yU8iO0aS2dF4G:Winter 2025!\r\nnext", "Winter"},
		{"8846f7eaee8fb117ad06bdd830b7586c:Password123\n", "Password123"},
		{"8846f7eaee8fb117ad06bdd830b7586c:Password123", "8846f7ea"},
		// /etc/shadow: the fields after the hash stay.
		{"root:$6$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuv:19000:0:99999:7:::", "abcdefghijklmnop"},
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
	// Left alone: a version pin, code with an escaped dot, an md5sum
	// line, and the shadow fields after a hash.
	for _, in := range []string{`pip install "requests==2.31.0.*"`, `re.compile(r"\d+\.\d+")`, `os\.path\.join`,
		"d41d8cd98f00b204e9800998ecf8427e  file.txt"} {
		e, _ := newCorpusEngine(t)
		if out, _ := e.Tokenize(in); out != in {
			t.Errorf("changed: %q -> %q", in, out)
		}
	}
}

// TestEngine_EscapedDotsMixedCaseRedacted: a name with escaped dots in
// mixed case is replaced like the same name with plain dots, which comes
// back in lower case; it used to go out as written.
func TestEngine_EscapedDotsMixedCaseRedacted(t *testing.T) {
	e, _ := newCorpusEngine(t)
	in := `grep -E 'Portal\.AcmeCorp-fixture\.com' access.log`
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(out), "acmecorp") {
		t.Fatalf("LEAK: %q", out)
	}
	if back := e.Detokenize(out); !strings.EqualFold(back, in) {
		t.Fatalf("round trip: %q -> %q -> %q", in, out, back)
	}
	if shadow, _ := e.Tokenize("root:$6$saltsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuv:19000:0:99999:7:::"); !strings.HasSuffix(shadow, ":19000:0:99999:7:::") {
		t.Fatalf("shadow fields changed: %q", shadow)
	}
	// An LM:NT pair starting its line is two hashes, not a hash and a
	// cracked password.
	pair := "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
	if out, _ := e.Tokenize(pair); strings.Contains(out, "FAKE-PASSWORD") || strings.Contains(out, "31d6cfe0") || e.Detokenize(out) != pair {
		t.Fatalf("LM:NT pair: %q", out)
	}
}
