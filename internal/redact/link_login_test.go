package redact

import (
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// hidden runs text through e, checks the exact way back, and returns what
// the provider sees.
func hidden(t *testing.T, e *Engine, text string) string {
	t.Helper()
	out, err := e.Tokenize(text)
	if err != nil {
		t.Fatal(err)
	}
	if back := e.Detokenize(out); back != text {
		t.Errorf("%q came back as %q (sent %q)", text, back, out)
	}
	return out
}

var passwordTokenRe = regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenPasswordPrefix) + `[0-9a-f]{24}`)

// One password has one placeholder, wherever it is written.
func TestLinkLogin_OnePlaceholder(t *testing.T) {
	e, _ := newTestEngine(t)
	seen := map[string]bool{}
	for _, text := range []string{
		"password=Winter#2024x",
		"https://bob:Winter#2024x@portal.acmebank.com/",
		"mysql://bob:Winter#2024x@10.20.30.9/",
		"curl -u bob:Winter#2024x https://portal.acmebank.com/",
		"Server=10.20.30.9;Database=erp;User Id=sa;Password=Winter#2024x;",
		"we logged in with Winter#2024x again",
	} {
		out := hidden(t, e, text)
		m := passwordTokenRe.FindString(out)
		if m == "" || strings.Contains(out, "Winter") || strings.Contains(out, "acmebank") || strings.Contains(out, "10.20.30") {
			t.Errorf("%q was sent as %q", text, out)
		}
		seen[m] = true
	}
	if len(seen) != 1 {
		t.Errorf("%d placeholders for one password: %v", len(seen), seen)
	}
}

func TestLinkLogin_Schemes(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, scheme := range []string{
		"redis", "rediss", "mysql+pymysql", "postgresql+psycopg2", "mssql", "mariadb", "smb", "ssh", "sftp", "socks5", "rtsp", "smtp",
		"oracle", "mqtt", "jdbc:postgresql", "mongodb+srv", "https", "HTTP", "ftp", "amqps", "ldaps", "winrm", "vnc",
	} {
		for _, user := range []string{"", "bob", "svc_backup", `ACME;bob`} {
			out := hidden(t, e, "url: "+scheme+"://"+user+":Pw7x@10.20.30.9:6379/0")
			if !strings.HasPrefix(out, "url: "+scheme+"://"+user+":"+tokenstore.TokenPasswordPrefix) || strings.Contains(out, "10.20.30.9") || !strings.HasSuffix(out, ".9:6379/0") {
				t.Errorf("%s with user %q: %q", scheme, user, out)
			}
		}
	}
}

func TestLinkLogin_Passwords(t *testing.T) {
	for _, pass := range []string{
		"p@ss7Word", "pa:ss7Word", "pa/ss7Word", "p@ss/7Wo:rd", "Win?ter&2025=x", "Winter%232024x", "$ecretPw1", "a", "root", "p@@7", "Pw7x!", "Ünter2025", `Pa\ss7x`,
		"[Win]7x", "8080x", "x,y;7Z",
	} {
		for _, host := range []string{"portal.acmebank.com", "10.20.30.9:8443", "[2001:470:1f0b:16ec::15]:443", "srv01"} {
			e, store := newTestEngine(t)
			for _, form := range []string{"see https://bob:%@^/x?y=1 now", "(postgres://bob:%@^)", `{"u":"mysql://bob:%@^/db"}`, "url=https://bob:%@^", "https://bob:%@^/mail/ann@example.com"} {
				text := strings.NewReplacer("%", pass, "^", host).Replace(form)
				out := hidden(t, e, text)
				if strings.Contains(out, ":"+pass+"@") || strings.Contains(out, strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":8443")) {
					t.Errorf("%q was sent as %q", text, out)
				}
				if !strings.Contains(out, "bob:") {
					t.Errorf("the user name of %q is gone: %q", text, out)
				}
			}
			if _, ok := store.LookupToken(pass); !ok {
				t.Errorf("%q @ %s: another value was stored", pass, host)
			}
		}
	}
}

func TestLinkLogin_TokenAsUser(t *testing.T) {
	const tok = "q7m2x9k4w8r1t6y3u5i0p2a7s4d9f1g8h3j6k0l5z2x8c4v7b1n9"
	for _, text := range []string{
		"git clone https://" + tok + "@github.com/x/y.git",
		"https://" + tok + ":@github.com/x/y.git",
		"https://" + tok + ":x-oauth-basic@github.com/x/y.git",
		"https://x-access-token:" + tok + "@github.com/x/y.git",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tok) || !strings.Contains(out, "github.com/x/y.git") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestLinkLogin_UserName(t *testing.T) {
	e, _ := newTestEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)zorblax`)})))
	out := hidden(t, e, "https://zorblax:Pw7x9@10.20.30.9/")
	if strings.Contains(out, "zorblax") || !strings.Contains(out, ":"+tokenstore.TokenPasswordPrefix) {
		t.Errorf("sent as %q", out)
	}
	out = hidden(t, e, "https://jane.roe@acmebank.com:Pw7x9@portal.acmebank.com/")
	if strings.Contains(out, "jane.roe") || strings.Contains(out, "Pw7x9") || strings.Contains(out, "acmebank") {
		t.Errorf("sent as %q", out)
	}
}

func TestLinkLogin_NotALogin(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, text := range []string{
		"http://localhost:5173/@vite/client",
		"http://localhost:8080/users/x@y",
		"http://127.0.0.1:3000/a:b@c",
		"docker://nginx:1.25@sha256:0123456789abcdef",
		"git+ssh://git@github.com:org/repo.git@main",
		"git+https://github.com/org/repo@v1.2.3#egg=x:y",
		"http://${HOST}:${PORT}/@x/y",
		"postgres://${DB_USER}:${DB_PASS}@${DB_HOST}/app",
		"postgres://{user}:{password}@{host}:{port}/{db}",
		"mysql://%s:%s@%s/%s",
		"https://<user>:<password>@<host>/",
		"https://git@example.com/x.git",
		"kafka://localhost:9092,localhost:9093/x@y",
		"see https://example.com/@someone/a:b",
		"http://[::1]:8080/@id/x",
		"https://unpkg.com/react@18.2.0/umd/react.js:12",
	} {
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

// Placeholders of older versions, which stood for a whole login.
func TestLinkLogin_OldPlaceholders(t *testing.T) {
	e, store := newTestEngine(t)
	tok, err := store.GetOrCreateToken("bob:Winter#2024x@db01.acmebank.com:3306", tokenstore.EntityConnString)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Detokenize("mysql://" + tok + "/erp"); got != "mysql://bob:Winter#2024x@db01.acmebank.com:3306/erp" {
		t.Errorf("restored as %q", got)
	}
	if out, err := e.Tokenize("mysql://" + tok + "/erp"); err != nil || out != "mysql://"+tok+"/erp" {
		t.Errorf("sent as %q, %v", out, err)
	}
}
