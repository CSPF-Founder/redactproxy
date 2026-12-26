package redact

import (
	"strings"
	"testing"
)

const (
	testLM = "aad3b435b51404eeaad3b435b51404ee"
	testNT = "8846f7eaee8fb117ad06bdd830b7586c"
)

// What grep and other tools write in front of a line of a dump is no user,
// and the user behind it no password.
func TestDumps_WithAPrefix(t *testing.T) {
	prefixes := []string{"", "12:", "dump.txt:", "dump.txt:12:", "loot/dump.txt:12:", "shadow:", "passwd:3:", "web01:", "10.20.4.11:", "backup-2024.bak:7:", "./passwd:"}
	users := []string{"Administrator", "jroe2", "svc_backup2", "krbtgt", "WEB02$", "Deploy2024"}
	for _, p := range prefixes {
		for _, u := range users {
			for _, line := range []string{
				u + ":500:" + testLM + ":" + testNT + ":::", u + ":x:0:0:root:/root:/bin/bash", u + ":*:19000:0:99999:7:::", u + ":!:19000:0:99999:7:::",
				u + ":!!:19000:0:99999:7:::", u + ":x:1000:1000:,,,:/home/" + u + ":/usr/sbin/nologin", u + ":$6$abcdefgh$Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw:19000:0:99999:7:::",
			} {
				e, _ := newTestEngine(t)
				in := p + line + "\n"
				out, err := e.Tokenize(in)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out, "FAKE-PASSWORD") {
					t.Errorf("%q -> %q", in, out)
				}
				if strings.Contains(out, testNT) || strings.Contains(out, "Zm9vYmFy") {
					t.Errorf("%q: the hash is in %q", in, out)
				}
				later := "the account " + u + " is old"
				if got, _ := e.Tokenize(later); !strings.HasSuffix(u, "$") && got != later {
					t.Errorf("after %q, %q -> %q", in, later, got)
				}
			}
		}
	}
	e, _ := newTestEngine(t)
	in := "SRV:jroe2:1104:" + testLM + ":" + testNT + ":::\nSRV:kroe3:1105:" + testLM + ":" + testNT + ":::\n"
	if out, _ := e.Tokenize(in); !strings.Contains(out, "SRV:jroe2:") || !strings.Contains(out, "SRV:kroe3:") {
		t.Errorf("a label on every line: %q", out)
	}
}

// A cracked password is found behind the same prefixes.
func TestDumps_CrackedWithAPrefix(t *testing.T) {
	for _, p := range []string{"", "12:", "dump.txt:", "dump.txt:12:"} {
		for _, line := range []string{"jroe2:Harbor!Lamp7:1104:" + testLM + ":" + testNT + ":::", "jroe2:Harbor!Lamp7:19000:0:99999:7:::", "jroe2:Harbor!Lamp7:1000:1000:x:/home/x:/bin/bash", "jroe2:" + testNT + ":Harbor!Lamp7"} {
			e, _ := newTestEngine(t)
			out, err := e.Tokenize(p + line)
			if err != nil || strings.Contains(out, "Lamp7") || !strings.HasPrefix(out, p+"jroe2:") {
				t.Errorf("%q -> %q, %v", p+line, out, err)
			}
			if later, _ := e.Tokenize("it is Harbor!Lamp7 there"); strings.Contains(later, "Lamp7") {
				t.Errorf("after %q the password is not known: %q", p+line, later)
			}
		}
	}
}
