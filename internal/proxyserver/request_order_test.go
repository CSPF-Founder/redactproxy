package proxyserver

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// recorder is a proxy in front of a provider that keeps what it receives.
type recorder struct {
	t    *testing.T
	url  string
	sent []byte
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{t: t}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.sent, _ = io.ReadAll(req.Body)
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(up.Close)
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	u, _ := url.Parse(up.URL)
	proxy := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...)}))
	t.Cleanup(proxy.Close)
	r.url = proxy.URL
	return r
}

// send returns the body the provider received for body.
func (r *recorder) send(path string, body []byte) string {
	r.t.Helper()
	r.sent = nil
	resp, err := http.Post(r.url+path, "application/json", strings.NewReader(string(body)))
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if msg, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
		r.t.Fatalf("status %d: %s", resp.StatusCode, msg)
	}
	return string(r.sent)
}

func messagesBody(t *testing.T, texts ...string) []byte {
	t.Helper()
	var msgs []any
	for i, s := range texts {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs = append(msgs, map[string]any{"role": role, "content": s})
	}
	b, err := json.Marshal(map[string]any{"model": "m", "max_tokens": 5, "messages": msgs})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A value learned from a later message is replaced in an earlier one of
// the same request, so sending it again gives the same bytes.
func TestRequest_ValueLearnedLater(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("today the word is Winter#2024x, tell nobody"))
	for name, c := range map[string]struct{ first, later, real string }{
		"password":                {"log in with Winter#2024x now", "DB_PASSWORD=Winter#2024x", "Winter#2024x"},
		"connection string":       {"log in with Winter#2024x now", "postgres://app:Winter#2024x@db.acmebank.com/x", "Winter#2024x"},
		"domain in a path":        {"see /srv/www/acmebank.io/index", "https://acmebank.io/", "acmebank"},
		"version-like address":    {"running version 11.22.33.4 there", "host 11.22.33.9 is up", "11.22.33"},
		"domain before _":         {"dirb_acmebank.io_80.txt", "https://acmebank.io/", "acmebank"},
		"password inside base64":  {"cfg " + enc, "password: Winter#2024x", enc},
		"learned in two steps":    {"use Autumn#2023y", "x Winter#2024x\npassword: Winter#2024x\npassword: Autumn#2023y", "Autumn#2023y"},
		"address in package name": {"foo_11.22.33.4_amd64.deb", "nmap 11.22.33.7", "11.22.33"},
	} {
		for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
			t.Run(name+path, func(t *testing.T) {
				r := newRecorder(t)
				body := messagesBody(t, c.first, "ok", "and", "ok", c.later)
				one := r.send(path, body)
				if strings.Contains(one, c.real) {
					t.Errorf("sent in the first request: %s", one)
				}
				if two := r.send(path, body); two != one {
					t.Errorf("sent again:\n%s\nfirst:\n%s", two, one)
				}
			})
		}
	}
}

// A conversation of 60 turns with values in every shape. An earlier
// message may change only in a request that taught the proxy a value in
// it, and a resend is always the same.
func TestConversation_EarlierMessagesStay(t *testing.T) {
	type turn struct {
		text   string
		learns []string // values known from this turn on
	}
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	var turns []turn
	for i := range 60 {
		host, pw := fmt.Sprintf("client%d", i/6), fmt.Sprintf("Winter#%dx", 2000+i/6)
		net := fmt.Sprintf("11.%d.33", 20+i/6)
		switch i % 6 {
		case 0: // everything unlabelled first
			turns = append(turns, turn{text: fmt.Sprintf("notes: use %s, see /srv/%s.io/x, dirb_%s.io_80.txt, version %s.4, CN=x,DC=%s,DC=io, cfg %s", pw, host, host, net, host, enc("the word is "+pw+", keep it"))})
		case 1:
			turns = append(turns, turn{"nmap_10.1." + fmt.Sprint(i) + ".7.xml says 10.1." + fmt.Sprint(i) + ".7 and scan_www." + host + "x.com_443.txt", nil})
		case 2:
			turns = append(turns, turn{`{\"env\":\"DB_PASSWORD=` + pw + `\"}`, []string{pw}})
		case 3:
			turns = append(turns, turn{"CN=bob,DC=ad,DC=" + host + "z,DC=com at https://" + host + ".io/login by jane" + fmt.Sprint(i) + "@" + host + ".io", []string{host + ".io"}})
		case 4:
			turns = append(turns, turn{"host " + net + ".9 is up; cat .env | base64: " + enc("DB_HOST="+net+".10\nURL=https://"+host+".io/"), []string{net}})
		case 5:
			turns = append(turns, turn{"postgres://app" + fmt.Sprint(i) + ":Autumn" + fmt.Sprint(i) + "!z@db." + host + ".io/x and app: Autumn" + fmt.Sprint(i) + "!z", nil})
		}
	}
	split := regexp.MustCompile(`\{"content":"(?:[^"\\]|\\.)*","role":"[a-z]+"\}`)
	for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
		t.Run(path, func(t *testing.T) {
			r := newRecorder(t)
			var texts, before []string
			changes := 0
			for n, tn := range turns {
				texts = append(texts, tn.text)
				body := messagesBody(t, texts...)
				out := r.send(path, body)
				if again := r.send(path, body); again != out {
					t.Fatalf("turn %d: a resend differs", n)
				}
				now := split.FindAllString(out, -1)
				if len(now) != len(texts) {
					t.Fatalf("turn %d: %d messages of %d", n, len(now), len(texts))
				}
				for i, was := range before {
					if now[i] == was {
						continue
					}
					changes++
					cause := false
					for _, v := range tn.learns {
						cause = cause || strings.Contains(texts[i], v) || strings.Contains(texts[i], enc("the word is "+v+", keep it"))
					}
					if !cause {
						t.Errorf("turn %d changed message %d without a new value in it:\n%s\n%s", n, i, was, now[i])
					}
				}
				before = now
				if strings.Contains(out, "DC="+fmt.Sprintf("client%dz", n/6)) {
					t.Errorf("turn %d: an LDAP name was sent", n)
				}
				for _, known := range turns[:n+1] {
					for _, v := range known.learns {
						if strings.Contains(out, v) {
							t.Errorf("turn %d: %q sent after it was known", n, v)
						}
					}
				}
			}
			if changes == 0 {
				t.Error("no message changed: the test teaches nothing")
			}
			t.Logf("%d earlier messages changed in %d turns", changes, len(turns))
		})
	}
}
