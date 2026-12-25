package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// `base64 -w0 file` prints no line break, so a shell prompt follows the
// "==" directly. The placeholder ends in a hex digit where the value did
// not, and the next one must still be recognized.
func TestDetokenize_PlaceholderAfterPlaceholder(t *testing.T) {
	run := b64("DB_HOST=10.20.30.40 and more")
	if !strings.HasSuffix(run, "=") {
		t.Fatal("the sample has no padding")
	}
	var cases []leakCase
	for _, next := range []string{
		"root@web.acmecorp-fixture.com:~#", "10.1.2.3", "10.1.2.3 # ", "web.acmecorp-fixture.com", "10-1-2-3.acmecorp-fixture.com",
		"212-734-2196", "+1 212-734-2196", "+919845012345", "2a02:26f0:85a3::8a2e:370:7334", "00:1b:44:11:3a:b7", `10\.1\.2\.3`, `web\.acmecorp-fixture\.com`, "10.1.2.*",
		"AKIAQWERTYUIOPASDFGH", githubPATPrefix + strings.Repeat("aB3d", 9), "password=Winter#2024x",
		run,
	} {
		cases = append(cases, leakCase{"before " + next, run + next, []string{run[:24]}, nil})
	}
	for _, v := range []string{"password: Winter#2024!", "Authorization: Bearer abcdefghijklmnop0123456789=="} {
		cases = append(cases, leakCase{v, v + "\n" + strings.Fields(v)[len(strings.Fields(v))-1] + "10.1.2.3 x", nil, nil})
	}
	runLeakCases(t, cases)
}

// afterPlaceholder looks back maxPlaceholderLen bytes: every minted
// placeholder that ends in a letter or digit must fit, and be seen.
func TestPlaceholderEnd(t *testing.T) {
	for _, c := range invariantCases(t) {
		e, store := newTestEngine(t)
		if _, err := e.Tokenize(c.in1); err != nil {
			t.Fatal(err)
		}
		entries, err := store.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, en := range entries {
			switch en.EntityType {
			case tokenstore.EntityDomain, tokenstore.EntityEmailLocal, tokenstore.EntityIPNetwork, tokenstore.EntityIPv6Network, tokenstore.EntityIntlPhone,
				tokenstore.EntityCard, tokenstore.EntityIBAN, tokenstore.EntitySSN:
				continue // not self-contained; see placeholderEndRe
			}
			tok := en.Token
			if !isAlnumByte(tok[len(tok)-1]) {
				continue
			}
			if len(tok) > maxPlaceholderLen || !afterPlaceholder("x"+tok, len(tok)+1) || afterPlaceholder(tok, len(tok)-1) {
				t.Errorf("%s: %q (%d bytes) is not seen as ending at its end", c.name, tok, len(tok))
			}
		}
	}
}
