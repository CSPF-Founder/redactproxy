package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// The signs a diff, a quote or a table puts in front of a line are no part
// of a link's scheme.
func TestLinkLogin_AfterASign(t *testing.T) {
	for link, pass := range map[string]string{
		"mysql://app:18#Tkkdvint@db01:3306/x": "18#Tkkdvint", "postgres://app:S3cretPass!9@${DB_HOST}/db": "S3cretPass!9", "https://bob:12#abcXYZ9@portal.acmebank.com/x": "12#abcXYZ9",
		"mysql+pymysql://app:2024#Winter!x@db01/x": "2024#Winter!x", "jdbc:mysql://app:99,Bottles!x@db01/x": "99,Bottles!x", "mongodb+srv://app:1)Secr3tPw@{host}/x": "1)Secr3tPw",
	} {
		for _, sign := range []string{"", "+", "++", "-", "- ", "+ ", ">", "> ", "|", "| ", "0+", "1", "+\t", "@@ +", "=+", "."} {
			text := "x\n" + sign + link + "\ny"
			e, store := newTestEngine(t)
			out := hidden(t, e, text)
			if _, ok := store.LookupToken(pass); !ok || strings.Contains(out, pass[3:]) || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
}
