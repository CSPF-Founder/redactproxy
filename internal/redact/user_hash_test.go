package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Thirty-two hex digits behind a name are a checksum or a password's hash:
// the hash if the name is a known user.
func TestUserHash_KnownUser(t *testing.T) {
	const hash = "8846f7eaee8fb117ad06bdd830b7586c"
	for _, f := range []string{"jwilson:" + hash, "x\njwilson:" + hash + "\ny", "JWilson:" + strings.ToUpper(hash), "+jwilson:" + hash, `{"o":"a\njwilson:` + hash + `\n"}`, "found jwilson:" + hash + ", ok"} {
		if !strings.Contains(f, `\n`) { // hidden there in any case
			unchanged(t, f)
		}
		for _, known := range []string{`ACMEBANK\jwilson:Winter2024!x`, "mail jwilson@acmebank.com now"} {
			for _, text := range []string{known + "\n" + f, f + "\n" + known} {
				sent, back := sendOnce(t, text)
				if strings.Contains(strings.ToLower(sent), hash) || !strings.Contains(sent, tokenstore.TokenPasswordHashPrefix) || back != text {
					t.Errorf("%q was sent as %q and came back as %q", text, sent, back)
				}
			}
			e, _ := newTestEngine(t)
			_, _ = e.Tokenize(f)
			_, _ = e.Tokenize(known)
			if again, _ := e.Tokenize(f); strings.Contains(strings.ToLower(again), hash) || e.Detokenize(again) != f {
				t.Errorf("%q was sent later as %q, back as %q", f, again, e.Detokenize(again))
			}
		}
	}
	for _, f := range []string{"setup.exe:" + hash, "other:" + hash, "jwilson:" + hash + "00", "xjwilson:" + hash, "jwilson:" + hash[:31], "jwilson.txt:" + hash} {
		if sent, _ := sendOnce(t, "mail jwilson@acmebank.com\n"+f); !strings.HasSuffix(sent, "\n"+f) {
			t.Errorf("%q was sent as %q", f, sent)
		}
	}
}
