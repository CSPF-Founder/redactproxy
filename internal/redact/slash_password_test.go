package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A password may start with a "/", as a path does.
func TestSlashPassword(t *testing.T) {
	for _, c := range [][2]string{
		{"password: /Harbor#42Lamp", "/Harbor#42Lamp"}, {`{"password": "/Harbor#42Lamp"}`, "/Harbor#42Lamp"}, {"DB_PASSWORD=/P@ss2024", "/P@ss2024"}, {"+DB_PASSWORD='/P@ss2024'", "/P@ss2024"},
		{"nxc smb 10.20.4.11 -u bob -p /P@ss2024", "/P@ss2024"}, {"password is /P@ss2024x now", "/P@ss2024x"}, {"pass=/P@ss2024x", "/P@ss2024x"},
	} {
		e, store := newTestEngine(t)
		if out := hidden(t, e, c[0]); !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", c[0], out)
		} else if _, ok := store.LookupToken(c[1]); !ok {
			t.Errorf("%q is not known after %q, sent as %q", c[1], c[0], out)
		}
	}
	unchanged(t, "PWD=/home/bob", "PWD=/srv2", "PWD=/app-1", "password: /run/secrets/db#1", "PWD=/data_2024", "password: /etc/pw1.txt", "PWD=/tmp/x@1", "password: /reset?token=1", "password: /reset2?x=1", "password: /changeme!", "PWD=/2024.1", "password=/^[a-z]+1$/",
		`password: /\d+$/`, "password: /${PASS1}", "password: /{{ pw1! }}", "--password=/v1:x", "PWD=/", "PWD=/c$1")
}
