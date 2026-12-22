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
		return 60 * time.Second
	}
	return 5 * time.Second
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
	} {
		e, _ := newTestEngine(t)
		in := strings.Repeat(s, 4000)
		start := time.Now()
		if _, err := e.Tokenize(in); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > limit {
			t.Errorf("4000 times %q took %v", s, took)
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
