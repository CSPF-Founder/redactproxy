package redact

import (
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// slowLimit is far above what linear work on these inputs takes, and far
// below what quadratic work does.
func slowLimit() time.Duration {
	if raceDetectorEnabled {
		return 20 * time.Second
	}
	return 5 * time.Second
}

// scaled is how often to repeat a text: n times, or far less with the race
// detector on, which looks for races and not for time.
func scaled(n int) int {
	if raceDetectorEnabled {
		return n / 20
	}
	return n
}

func timeOf(f func()) time.Duration {
	start := time.Now()
	f()
	return time.Since(start)
}

// Each text repeats what one rule starts on and never finishes, so a rule
// that scans ahead from every start takes time in the square of the length.
func TestTokenize_RepeatedStartsStayFast(t *testing.T) {
	limit := slowLimit()
	var texts []string
	for _, s := range []string{
		"-----BEGIN PRIVATE KEY-----\n",
		`-----BEGIN PRIVATE KEY-----\n`,
		"secretsdump.py a/b:",
		"impacket-secretsdump.py a/b:",
		`<input name="password" value="`,
		"1.3.6.1.2.1.4.20.1.1.",
		`10\.1\.`,
		"password=",
		"deploy.sh ",
		"version 1.2.3.4 ",
		"x@" + strings.Repeat("a.", 120),
		"define('X_KEY', ", "machine a login b password ", "curl -u ", "mysql -p", `net use \\h `, "snmpwalk -c ", "smbclient -U a%", "*:*:*:a:",
		"otpauth://a?", "DC=a,", "DC=acmebank,DC=com,", "a[.]", "tok0123456789abcdef[.]", "TOK0123456789ABCDEF.", "00-50-56-", "0050.56a1.", "System.IO.", "xfreerdp /p:", "a.lan ",
	} {
		texts = append(texts, strings.Repeat(s, scaled(4000)))
	}
	for _, s := range []string{"curl \n  -x ", "curl -x ", "curl\n -u a", "mysql -x ", "net use a "} {
		texts = append(texts, strings.Repeat(s, scaled(400000/len(s))))
	}
	// Rows of numbers, joined in any way.
	for _, s := range []string{"1_", "10_1_2_3_", "img_2024_10_01_000001.png\n", "1.", "1:", "1-", "1/", `1\`, "0:50:56:", "2.1.10.in-addr.arpa.", `A\n`, `ACMEBANK\n`, `ACMEBANK\jdoe `, ":CLEARTEXT:", "redis-cli -a ", "psexec -p ", "schtasks /rp ", "postgres://a:1/b@", "NT: ", "JWT_SECRET=", "DC = a, "} {
		texts = append(texts, strings.Repeat(s, scaled((128<<10)/len(s))))
	}
	// One long run between two "@", with a place to cut at every other byte.
	for _, s := range []string{"a.", "a-", "a_"} {
		texts = append(texts, "x@"+strings.Repeat(s, scaled(80000))+"c@d.com")
	}
	for _, in := range texts {
		e, _ := newTestEngine(t)
		start := time.Now()
		if _, err := e.Tokenize(in); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > limit {
			t.Errorf("%d bytes of %.40q... took %v", len(in), in, took)
		}
	}
}

func TestPrivateKey_PairsBeginAndEnd(t *testing.T) {
	body := strings.Repeat("MIIEpAIBAAKCAQEA", 4)
	key := "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"
	runLeakCases(t, []leakCase{
		{"two keys", key + "\nmiddle\n" + key, []string{body}, []string{"\nmiddle\n"}},
		{"cut off after a whole one", key + "\nmiddle\n-----BEGIN RSA PRIVATE KEY-----\n" + body, []string{body}, []string{"\nmiddle\n"}},
		{"BEGIN twice, no END", "-----BEGIN PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n" + body + "\nafter", []string{body}, []string{"after"}},
		{"END first", "-----END PRIVATE KEY-----\n" + key, []string{body}, []string{"-----END PRIVATE KEY-----\n"}},
	})
}

func TestImpacket_TwoCommandsOnOneLine(t *testing.T) {
	runLeakCases(t, []leakCase{{"two", "secretsdump.py a/b:Summer2024@h && psexec.py c/d:Winter2025@h",
		[]string{"Summer2024", "Winter2025"}, []string{"secretsdump.py a/b:", "psexec.py c/d:"}}})
}

// oldPEMKeyRe is the single pattern pemBlocks replaced, kept as the
// reference for what it must find.
var oldPEMKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----` +
	`|(?:(?:\s|\\[rn])+(?:\d+[ \t]*[→|:]?[ \t]*)?(?:(?:(?:Proc-Type|DEK-Info|Version|Comment): [^\r\n\\]*)|[A-Za-z0-9+/=]{16,}|\d+[→|:]?)?)+)`)

func TestPEMBlocks_SameAsSinglePattern(t *testing.T) {
	parts := []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", "-----END PRIVATE KEY-----",
		"\n", "\n", `\n`, " ", "12→", "Proc-Type: 4,ENCRYPTED", "MIIEpAIBAAKCAQEAabcd", "text", "-----"}
	r := rand.New(rand.NewSource(1))
	for range 20000 {
		var b strings.Builder
		for range r.Intn(14) {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		s := b.String()
		if got, want := pemBlocks(s), wholeSpans(oldPEMKeyRe, s); !slices.Equal(got, want) {
			t.Fatalf("%q:\n got %v\nwant %v", s, got, want)
		}
	}
}
