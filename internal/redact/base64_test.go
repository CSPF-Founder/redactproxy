package redact

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// wrap64 breaks s into lines of n characters joined by sep.
func wrap64(s string, n int, sep string) string {
	var lines []string
	for len(s) > n {
		lines, s = append(lines, s[:n]), s[n:]
	}
	return strings.Join(append(lines, s), sep)
}

func utf16le(s string) string {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, utf16.Encode([]rune(s)))
	return b.String()
}

const clientEnv = "APP_NAME=portal\nAPP_URL=https://portal.acmecorp-fixture.com/login\nDB_HOST=10.20.30.40\nDB_PASSWORD=Winter#2024x\nMAIL_FROM=jane.roe@acmecorp-fixture.com\nCACHE_DRIVER=file\nQUEUE=sync\n"

func TestBase64_Replaced(t *testing.T) {
	env := b64(clientEnv)
	whole := func(run string) []string { return []string{run, run[:20], run[len(run)-20:]} }
	numbered := ""
	for i, l := range strings.Split(wrap64(env, 76, "\n"), "\n") {
		numbered += fmt.Sprintf("%6d\t%s\n", i+1, l)
	}
	arrow := strings.ReplaceAll(numbered, "\t", "→")
	psRun := b64(utf16le(`Invoke-WebRequest http://dc01.acmecorp-fixture.com/a.ps1 -OutFile a.ps1`))
	slashy := b64("???>>>???>>> https://portal.acmecorp-fixture.com/??>>") // has "/" and "+"
	url := base64.RawURLEncoding.EncodeToString([]byte("???>>>???>>> https://portal.acmecorp-fixture.com/??>>"))
	if !strings.Contains(slashy, "/") || !strings.ContainsAny(url, "-_") {
		t.Fatal("the samples do not use the characters they test")
	}
	noPad := strings.TrimRight(b64("ssh root@10.20.30.40 -p 2222"), "=")
	tf := b64("#!/bin/bash\naws s3 cp s3://acmecorp-fixture.com/boot.sh /tmp\ncurl http://10.20.30.41/x\n")
	runLeakCases(t, []leakCase{
		{"kubernetes secret", "apiVersion: v1\nkind: Secret\ndata:\n  config.env: " + env + "\n  mode: cHJvZA==\n", whole(env), []string{"  config.env: ", "\n  mode: cHJvZA==\n"}},
		{"kubernetes JSON", `{"data":{"host":"` + b64("db01.acmecorp-fixture.com:5432") + `"}}`, []string{b64("db01.acmecorp-fixture.com:5432")}, []string{`{"data":{"host":"`, `"}}`}},
		{"wrapped at 76", "$ base64 .env\n" + wrap64(env, 76, "\n") + "\n$ ", whole(env), []string{"$ base64 .env\n", "\n$ "}},
		{"wrapped at 64, CRLF", wrap64(env, 64, "\r\n") + "\r\nend", whole(env), []string{"\r\nend"}},
		{"wrapped, literal \\n", `{"out":"` + wrap64(env, 76, `\n`) + `\ndone"}`, whole(env), []string{`{"out":"`, `\ndone"}`}},
		{"wrapped and indented", "ca: |\n    " + wrap64(env, 64, "\n    ") + "\nnext: 1", whole(env), []string{"ca: |\n    ", "\nnext: 1"}},
		{"wrapped, then a word", wrap64(strings.TrimRight(b64(clientEnv+"xx"), "="), 76, "\n") + "\ndone", nil, []string{"\ndone"}},
		{"line numbers", numbered, whole(env), []string{"     1\t", "\n     2\t", "\n     3\t"}},
		{"line numbers, arrow", arrow, whole(env), []string{"     1→", "\n     2→"}},
		{"PowerShell", "powershell.exe -nop -enc " + psRun, whole(psRun), []string{"powershell.exe -nop -enc "}},
		{"base64url", "?state=" + url + "&x=1", whole(url), []string{"?state=", "&x=1"}},
		{"no padding", "key " + noPad + " end", whole(noPad), []string{"key ", " end"}},
		{"JSON slashes", `{"v":"` + strings.ReplaceAll(slashy, "/", `\/`) + `"}`, whole(strings.ReplaceAll(slashy, "/", `\/`)), []string{`{"v":"`}},
		{"terraform state", `{"attributes":{"user_data_base64":"` + tf + `","id":"i-0abc"}}`, whole(tf), []string{`"id":"i-0abc"`}},
		{"after a path", "/export/" + env, whole(env), []string{"/export/"}},
		{"after a diff's plus", "+" + env, whole(env), nil},
		{"after a dash", "token-" + slashy, whole(slashy), []string{"token-"}},
		{"cut at the front", env[3:], whole(env[3:]), nil},
		{"cut at the end", env[:len(env)-7], whole(env[:len(env)-7]), nil},
		{"two on two lines", noPad + "\n" + b64("another host: 10.99.98.97, port 22") + "\n", []string{noPad, b64("another host: 10.99.98.97, port 22")}, nil},
		{"a label finds it first", "DB_PASSWORD=" + noPad, whole(noPad), []string{"DB_PASSWORD="}},
	})
}

func TestBase64_LeftAlone(t *testing.T) {
	sum := sha512.Sum512([]byte("x"))
	r := rand.New(rand.NewSource(3))
	der, png := make([]byte, 900), append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), make([]byte, 300)...)
	r.Read(der)
	withURL := append(append(append([]byte{}, der[:240]...), strings.Repeat("http://crl.acmecorp-fixture.com/root.crl ", 4)...), der[240:]...)
	r.Read(png[16:])
	runLeakCases(t, same(
		"greeting: "+b64("hello world, nothing to see here at all"),
		"docs: "+b64("see https://github.com/kubernetes/kubernetes for more"),
		"short: MTAuMjAuMzAuNDA=", // 10.20.30.40, under 24 characters
		"sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"commit 24438e51023af3bfc1db8aed43c1342817e8cfcd",
		`"integrity": "sha512-`+base64.StdEncoding.EncodeToString(sum[:])+`"`,
		"/usr/share/javascript/bootstrap/dist/js/components/internal/utilities",
		"src/main/java/org/springframework/boot/autoconfigure/AutoConfigurationImportSelector",
		"function abstractUnitOfWorkRepositoryFactoryBeanPostProcessor(e,t){return t.internalSerializationUtilities}",
		"-----BEGIN CERTIFICATE-----\n"+wrap64(base64.StdEncoding.EncodeToString(der), 64, "\n")+"\n-----END CERTIFICATE-----",
		"-----BEGIN CERTIFICATE-----\n"+wrap64(base64.StdEncoding.EncodeToString(withURL), 64, "\n")+"\n-----END CERTIFICATE-----",
		wrap64(base64.StdEncoding.EncodeToString(withURL), 64, "\\n"),
		"cert: "+base64.StdEncoding.EncodeToString(withURL),
		"data:image/png;base64,"+base64.StdEncoding.EncodeToString(png),
		b64(b64("portal.acmecorp-fixture.com 10.20.30.40")), // one level only
	))
}

func TestBase64_RulesApplyInside(t *testing.T) {
	name := b64("Welcome to the ZorblaxCorp staging area")
	host := b64("ssh admin@box.training.cyber-range.net")
	version := b64("running version 11.22.33.4 of the server")
	secret := b64("the word of the day is Winter#2024x, thanks")
	e, _ := newTestEngine(t)
	tokenize := func(s string) string {
		t.Helper()
		out, err := e.Tokenize(s)
		if err != nil {
			t.Fatal(err)
		}
		if back := e.Detokenize(out); back != s {
			t.Fatalf("restored %q, want %q", back, s)
		}
		return out
	}
	if out := tokenize(name); out != name {
		t.Errorf("name without a rule: %q", out)
	}
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)zorblaxcorp")})))
	if out := tokenize(name); out == name {
		t.Error("blocked name left in base64")
	}
	if out := tokenize(host); out == host {
		t.Error("new domain left in base64")
	}
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^cyber-range\.net$`)})
	if out := tokenize(host); out != host {
		t.Errorf("allowed domain: %q", out)
	}
	// Values that count only once they are known, seen before that.
	for enc, establish := range map[string]string{version: "host 11.22.33.4 is up", secret: "password: Winter#2024x"} {
		if out := tokenize(enc); out != enc {
			t.Errorf("unknown value: %q", out)
		}
		if out := tokenize(establish + "\n" + enc); strings.Contains(out, enc) {
			t.Errorf("known in the same text, left in base64: %q", out)
		}
		if out := tokenize(enc); out == enc {
			t.Errorf("known by now (%s), still served from the cache", establish)
		}
	}
}

func TestBase64_SamePlaceholder(t *testing.T) {
	e, _ := newTestEngine(t)
	a, err := e.Tokenize("x: " + b64(clientEnv))
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.Tokenize("another place, x: " + b64(clientEnv))
	if err != nil || !strings.HasSuffix(b, a) {
		t.Errorf("%q, then %q (%v)", a, b, err)
	}
}

func TestBase64_Find(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, in := range []string{"cfg " + b64(clientEnv), "https://cdn.jsdelivr.net/x.png?d=" + b64("host=10.20.30.40&user=svc")} {
		found, err := e.Find(in)
		if err != nil || len(found) != 1 || !strings.Contains(found[0].Type, "base64") {
			t.Errorf("Find(%.50q) = %v, %v", in, found, err)
		}
	}
	if found, _ := e.Find(b64("hello world, nothing to see here at all")); len(found) != 0 {
		t.Errorf("found %v", found)
	}
}

func TestBase64_Off(t *testing.T) {
	e, _ := newTestEngine(t)
	in := "cfg: " + b64(clientEnv)
	on, err := e.Tokenize(in)
	if err != nil || on == in {
		t.Fatalf("on: %q, %v", on, err)
	}
	off := FilterDetectors(DefaultCategorizedDetectors(), map[string]bool{"encoded.base64": true})
	e.SetDetectors(off)
	if out, _ := e.Tokenize(in); out != in {
		t.Errorf("off, messages: %q", out)
	}
	if found, _ := e.Find(in); len(found) != 0 {
		t.Errorf("off, system prompt: %v", found)
	}
	if back := e.Detokenize(on); back != in {
		t.Errorf("a placeholder from before: %q", back)
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMxMjMifQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA", 4) + "\n-----END PRIVATE KEY-----"
	for _, s := range []string{jwt, key, "password: " + b64("Winter#2024x is it"), "Authorization: Basic " + b64("admin:Winter#2024x")} {
		if out, _ := e.Tokenize(s); out == s {
			t.Errorf("off, other detectors: %q left", s)
		}
	}
	e.SetDetectors(DefaultDetectors())
	if out, _ := e.Tokenize(in); out != on {
		t.Errorf("on again: %q", out)
	}
}

func TestBase64_VeryLong(t *testing.T) {
	defer func(n int) { maxBase64Chars = n }(maxBase64Chars)
	maxBase64Chars = 40000                                         // 30 KB of text
	filler := strings.Repeat("lorem ipsum dolor sit amet, ", 1300) // 36 KB
	for name, c := range map[string]struct {
		text   string
		change bool
		warn   bool
	}{
		"found in the first part": {"host 10.20.30.40 " + filler, true, false},
		"found after it":          {filler + " host 10.20.30.40", false, true},
		"short enough":            {filler[:29000] + " host 10.20.30.40", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newTestEngine(t)
			var log bytes.Buffer
			e.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
			runs := 1
			if c.warn {
				runs = 2
			}
			for i := range runs {
				in := fmt.Sprintf("%d ", i) + b64(c.text)
				out, err := e.Tokenize(in)
				if err != nil {
					t.Fatal(err)
				}
				if (out != in) != c.change {
					t.Errorf("%s: changed = %v", name, out != in)
				}
				if e.Detokenize(out) != in {
					t.Errorf("%s: not restored", name)
				}
			}
			if n := strings.Count(log.String(), "base64"); (n == 1) != c.warn {
				t.Errorf("%s: %d warnings: %.300s", name, n, log.String())
			}
			if strings.Contains(log.String(), "lorem") {
				t.Errorf("%s: decoded text logged", name)
			}
		})
	}
}

// Random texts holding base64 of any length, cut and glued any way, come
// back as they were, also after a second pass.
func TestBase64_RoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	words := []string{"host 10.20.30.40", " portal.acmecorp-fixture.com", "\n", " é ", "a", " jane.roe@acmecorp-fixture.com", "x=1;"}
	glue := []string{"", " ", "\n", `\n`, "/", "-", "=", `"`, "1\t", "+", `\/`, "data:", "."}
	e, _ := newTestEngine(t)
	for range 1500 {
		var b strings.Builder
		for range 1 + r.Intn(4) {
			var p strings.Builder
			for range r.Intn(9) {
				p.WriteString(words[r.Intn(len(words))])
			}
			enc := b64(p.String())
			switch r.Intn(5) {
			case 0:
				enc = base64.RawURLEncoding.EncodeToString([]byte(p.String()))
			case 1:
				enc = wrap64(enc, 24+4*r.Intn(14), glue[2+r.Intn(2)])
			case 2:
				enc = enc[min(len(enc), r.Intn(6)):]
			}
			b.WriteString(glue[r.Intn(len(glue))] + enc + glue[r.Intn(len(glue))])
		}
		in := b.String()
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if back := e.Detokenize(out); back != in {
			t.Fatalf("restored\n     %q\nwant %q\nfrom %q", back, in, out)
		}
		// A line glued to a word may be found only once those before it are
		// replaced, so a second pass may replace more, never a placeholder.
		again, err := e.Tokenize(out)
		if err != nil || e.Detokenize(again) != in {
			t.Fatalf("again\n     %q\nfrom %q (%v)", again, out, err)
		}
		for _, tok := range regexp.MustCompile(blockedShape).FindAllString(out, -1) {
			if strings.Count(again, tok) < strings.Count(out, tok) {
				t.Fatalf("%s was replaced\n     %q\nfrom %q", tok, again, out)
			}
		}
	}
}

func TestBase64_Linear(t *testing.T) {
	line := wrap64(strings.Repeat("QUJDREVGR0hJSktM", 5), 76, "")
	for name, s := range map[string]string{
		"one run":       strings.Repeat("aGVsbG8gd29ybGQg", 4000),
		"wrapped lines": strings.Repeat(line+"\n", 4000),
		"separate runs": strings.Repeat("aGVsbG8gd29ybGQgaGVsbG8g ", 4000),
		"no text":       strings.Repeat("e3b0c44298fc1c149afbf4c8996fb924/", 4000),
		"backslashes":   strings.Repeat(`\\`, 40000),
		"one long path": strings.Repeat("abcdefghijklmnopqrstuvwxyzab/", 4000),
		"mixed":         strings.Repeat("abcdefghijklmnopqrstuvwxyzab/abc-d_", 4000),
	} {
		var took [2]time.Duration
		for i, in := range []string{s, strings.Repeat(s, 8)} {
			start := time.Now()
			for range 3 {
				base64Texts(in, func(base64Run, string, bool) {})
			}
			took[i] = time.Since(start)
		}
		if took[1] > 40*max(took[0], time.Millisecond) {
			t.Errorf("%s: 8 times the text took %v after %v", name, took[1], took[0])
		}
	}
}
