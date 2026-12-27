package redact

import (
	"fmt"
	"strings"
	"testing"
)

// keyPlaces are places a key stands in.
var keyPlaces = []string{"PRIVATE-TOKEN: %s", "found %s in .env", "%s\nnext", "x '%s' y", `{"a":"%s"}`, "%s, and", "(%s)", "%s@gitlab.com",
	"https://oauth2:%s@git.brightmoor.com/x.git"}

// checkKeyHidden sends key in each of the places: nothing of it may be left,
// and it has to come back.
func checkKeyHidden(t *testing.T, label, key string) {
	t.Helper()
	for _, place := range keyPlaces {
		if label != "" && strings.HasPrefix(place, "https:") {
			continue // a login in a link has no label
		}
		e, _ := newTestEngine(t)
		in := fmt.Sprintf(place, label+key)
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		_, behind, _ := strings.Cut(place, "%s")
		last := key[len(key)-1:] // a placeholder can end in the same letter or digit
		if strings.Contains(out, key[len(key)-8:]) || !isAlnumByte(last[0]) && strings.HasSuffix(out, last+behind) {
			t.Errorf("%q sent as %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q sent as %q, restored as %q", in, out, back)
		}
	}
}

// A random key can end in "-", behind which there is no end of a word.
func TestKeyEndsInDash(t *testing.T) {
	for _, k := range []struct{ label, key string }{
		{"", "glpat-" + keyChars[:19]}, {"", "glrt-" + keyChars[:19]}, {"", "gldt-" + keyChars[:19]}, {"", "glpat-" + keyChars[:43]},
		{"", "AIzaSy" + keyChars[:32]}, {"", "dckr_pat_" + keyChars[:26]}, {"", "dckr_oat_" + keyChars[:31]}, {"", "GOCSPX-" + keyChars[:27]},
		{"", "123456789:AA" + keyChars[:32]}, {"", "SG." + keyChars[:22] + "." + keyChars[:42]}, {"", "hvs." + keyChars[:90]},
		{"", "sk-proj-" + keyChars[:40] + "T3BlbkFJ" + keyChars[:40]}, {"", "M" + keyChars[:23] + "." + keyChars[:6] + "." + keyChars[:27]},
		{"", "eyJ" + keyChars[:20] + "." + keyChars[:30] + "." + keyChars[:63]},
		{"Bearer ", keyChars[:19]}, {"Bearer ", keyChars[:40]}, {"api_key = ", keyChars[:19]}, {"api_key = ", keyChars[:31]},
	} {
		checkKeyHidden(t, k.label, k.key+"-")
		checkKeyHidden(t, k.label, k.key[:len(k.key)-1]+"--")
		checkKeyHidden(t, k.label, k.key+"_")
	}
}

// A newer GitLab token ends in its version, the length and a checksum.
func TestKeyEnd_GitLabChecksum(t *testing.T) {
	for _, end := range []string{".01.0w1q7x2ab", ".0w1q7x2ab"} {
		for _, prefix := range []string{"glpat-", "glrt-t1_", "gldt-"} {
			checkKeyHidden(t, "", prefix+keyChars[:44]+end)
			checkKeyHidden(t, "", prefix+keyChars[:43]+"-"+end)
		}
	}
}

// A line of dashes is no key, nor part of the key before it.
func TestKeyEnd_LineOfDashes(t *testing.T) {
	line := strings.Repeat("-", 40)
	for _, text := range []string{"glpat-" + line, "glrt-" + line, "AIzaSy" + line, "Bearer " + line, "api_key " + line + "\n1", "glpat-your-token-here" + line} {
		e, _ := newTestEngine(t)
		if out, _ := e.Tokenize(text); out != text {
			t.Errorf("%q sent as %q", text, out)
		}
	}
	for _, key := range []string{"glpat-" + keyChars[:20], "Bearer " + keyChars[:40], "hvs." + keyChars[:90]} {
		e, _ := newTestEngine(t)
		out, _ := e.Tokenize(key + line)
		if alone, _ := e.Tokenize(key); out != alone+line {
			t.Errorf("%q sent as %q, alone as %q", key+line, out, alone)
		}
	}
}

// A key right before "@" and a company's host is no name of an address, which
// comes back in small letters.
func TestKeyBeforeHost(t *testing.T) {
	keys := []string{"glpat-" + keyChars[:19] + "-", "hf_" + keyChars[:36], "GOCSPX-" + keyChars[:28], "123456789:AA" + keyChars[:33], "npm_" + keyChars[:36],
		"AIzaSy" + keyChars[:33], "eyJ" + keyChars[:20] + "." + keyChars[:30] + "." + keyChars[:63], "ATBB" + keyChars[:32]}
	for _, k := range keyKinds {
		if !strings.Contains(k.key, "whsec_") {
			keys = append(keys, k.key)
		}
	}
	for _, key := range keys {
		for _, place := range []string{"%s@git.brightmoor.com", "git clone %s@git.brightmoor.com:x/y.git", "TOKEN=%s@git.brightmoor.com", `{"a":"%s@git.brightmoor.com"}`,
			`a\n%s@brightmoor.com`, "<%s@git.brightmoor.com>", "%s@gmail.com"} {
			e, _ := newTestEngine(t)
			in := fmt.Sprintf(place, key)
			out, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, key[len(key)-8:]) || strings.Contains(out, "brightmoor") {
				t.Errorf("%q sent as %q", in, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q sent as %q, restored as %q", in, out, back)
			}
			if alone, _ := e.Tokenize(key); !strings.Contains(out, alone) {
				t.Errorf("%q sent as %q, alone as %q", in, out, alone)
			}
		}
	}
	e, _ := newTestEngine(t) // still an address
	if out, _ := e.Tokenize("Jane.Roe@git.brightmoor.com"); !strings.HasPrefix(out, "user-") {
		t.Errorf("sent as %q", out)
	}
}
