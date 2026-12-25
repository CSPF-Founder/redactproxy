package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A password in a link to a database, a file server or a web page is
// hidden whatever it and the host look like.
func TestLinkLogin_AnyPasswordAnyHost(t *testing.T) {
	check := func(text, pass string) {
		t.Helper()
		e, store := newTestEngine(t)
		out := hidden(t, e, text)
		if strings.Contains(out, pass) || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
		if _, ok := store.LookupToken(pass); !ok {
			t.Errorf("%q: another value was stored", text)
		}
	}
	passwords := []string{"2024#Winter!x", "99,Bottles!x", "1)Secr3tPw", "123456#", "2024;Pw!x", "S3cretPass!9", "12]Xy7!z"}
	for _, pass := range append(passwords, "2024/Winter!x", "1234?abcDEF", "ab/cd9XyZ!", "Zq9/kL2+mN8=", "p$word/Abc9") {
		for _, host := range []string{"db01.acmebank.com:5432", "cache:6379", "10.1.2.3", "${DB_HOST}:5432", "$DB_HOST", "{host}", "{{ db_host }}", "<host>", "%s", "%(host)s", "$(hostname)", "***", "%DB_HOST%", "#{host}", "db01:5432:foo"} {
			for _, user := range []string{"app", "", "john.smith", "jsmith%40acmebank.com", "jane.roe@acmebank.com"} {
				for _, scheme := range []string{"postgres", "redis", "mongodb+srv", "ftp", "jdbc:mysql"} {
					check(scheme+"://"+user+":"+pass+"@"+host+"/x", pass)
				}
			}
		}
	}
	for _, pass := range append(passwords, "ab/cd9XyZ!") {
		for _, host := range []string{"portal.acmebank.com", "10.1.2.3:8443", "${API_HOST}", "{host}"} {
			for _, user := range []string{"app", "john.smith", "jsmith%40acmebank.com"} {
				check("https://"+user+":"+pass+"@"+host+"/x", pass)
			}
		}
	}
}

func TestLinkLogin_StillNotALogin(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, text := range []string{
		"http://web:3000/@scope/pkg", "http://localhost:3000#/users/x@y", "http://web:3000#/x@y", "http://web:3000/a?b=x@y", "http://web:3000?mail=x@y", "postgres://db:5432/app?user=x@y",
		"mongodb://db1:27017,db2:27017/app?x=a@b", "https://github.com:org/repo@main", "https://git@github.com:org/repo@main", "ssh://git@github.com:org/repo.git@main",
		"postgres://$USER:$PASS@$HOST/db", "postgres://${U}:${P}@${H}:5432/db", "mysql://{u}:{p}@{h}/x", "http://${H}:3000/@x", "(http://web:80)@x", "redis://cache:6379/0", "https://<user>:<pass>@{host}",
		"http://app:$PORT/@x", "https://example.com:443/@a/b",
	} {
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
