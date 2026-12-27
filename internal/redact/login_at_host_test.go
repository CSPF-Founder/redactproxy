package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// "user/password@host" and "user:password@host" are no email addresses,
// which are stored in lower case.
func TestLoginAtHost(t *testing.T) {
	for _, tt := range [][2]string{
		{"sqlplus scott/T1gerPw@db01.fjordline.net", "T1gerPw"},
		{"sqlplus -S scott/T1gerPw@//db01.fjordline.net:1521/ORCL", "T1gerPw"},
		{"sqlplus scott/tiger@db01.fjordline.net", "tiger"},
		{"impdp system/oracle12@10.20.30.9/ORCL dumpfile=x.dmp", "oracle12"},
		{"use svc:HarborLamp42@files.fjordline.net for the share", "HarborLamp42"},
		{"'svc:HarborLamp42@10.20.30.9'", "HarborLamp42"},
		{"login=svc_backup:Harbor!Lamp42@files.fjordline.net", "Harbor!Lamp42"},
		{"rsync -av ops:RsPw77A@bk.fjordline.net::data /mnt", "RsPw77A"},
		{"ops:RsPw77A@10.20.30.9::data", "RsPw77A"},
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, tt[0])
		if strings.Contains(out, tt[1]) || strings.Contains(out, "fjordline") || strings.Contains(out, "10.20.30") || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
		if again := hidden(t, e, `password="`+tt[1]+`"`); passwordTokenRe.FindString(again) != passwordTokenRe.FindString(out) {
			t.Errorf("%q has two placeholders", tt[1])
		}
	}
	// Email addresses, packages and paths.
	for _, text := range []string{
		"mailto:JaneRoe99@fjordline.net", "email:JaneRoe99@fjordline.net", "cc: ann@fjordline.net", "SMTP:JaneRoe99@fjordline.net",
		"https://fjordline.net/users/JaneRoe99@fjordline.net", "loot/mail/JaneRoe99@fjordline.net", "npm:React18x@latest", "npm:Foo2/Bar3x@1.2.3",
		"git@github.com:Org/Repo2x@main", "a:b@c", "rsync ops@bk.fjordline.net::data", "Foo:Bar1Baz@Qux::Quux", "docker pull registry/Tool2x@sha256:abc", "uses: Azure/Login2x@v1",
	} {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(text)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
