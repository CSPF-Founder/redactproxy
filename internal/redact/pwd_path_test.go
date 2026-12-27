package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// PWD is a folder in every list of variables, whatever stands near it.
func TestPWD_IsAPath(t *testing.T) {
	unchanged(t,
		"uid=1000(kali) gid=1000(kali)\nPWD=/home/kali\ncd /home/kali/engagement", "uid=0 PWD=/ OLDPWD=/root/loot-2024", "sudo: kali : TTY=pts/1 ; PWD=/home/kali/x1 ; USER=root ; uid=0", `uid=1 PWD=C:\Users\kali2`, "server=x\nPWD=~/work2", "uid=5 OLDPWD=/var/www/html1",
	)
	for _, text := range []string{"Server=10.1.2.3;Uid=sa;Pwd=/aB3x!9;", "Server=10.1.2.3;Uid=sa;Pwd=Harbor;", "server=x;uid=sa;PWD=Harbor2!;"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
