package redact

import (
	"regexp"
	"strings"
	"testing"
)

// A user name like an escape, once its domain is known.
func TestWindowsLogin_NameLikeAnEscapeOfKnownDomain(t *testing.T) {
	logins := map[string]string{
		`ACMEBANK\nwilson`: "wilson", `ACMEBANK\tjones`: "jones", `ACMEBANK\rlee`: "rlee", `ACMEBANK\nwilson logged on`: "wilson", `added ACMEBANK\rcastellanos.`: "castellanos",
	}
	breaks := []string{
		`ACMEBANK\nServer`, `ACMEBANK\nDC01`, `ACMEBANK\ttab`, `ACMEBANK\nfailed`, `ACMEBANK\n10 hosts`, `ACMEBANK\nwill`, `ACMEBANK\nhost: x`, `ACMEBANK\nxyzzy = 1`, `ACMEBANK\r\nnext`,
		`ACMEBANK\t\tx`, `ACMEBANK\npassword`, `ACMEBANK\nfoo`, `ACMEBANK\nnotes.txt`, `ACMEBANK\n`,
	}
	for text := range logins {
		unchanged(t, text)
	}
	unchanged(t, breaks...)
	for name, learn := range map[string]func(e *Engine){
		"login": func(e *Engine) { hidden(t, e, `[+] ACMEBANK\jdoe:Harbor!Lamp42`) },
		"block": func(e *Engine) {
			e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)acmebank`)})))
		},
	} {
		for text, user := range logins {
			e, _ := newTestEngine(t)
			learn(e)
			if out := strings.ToLower(hidden(t, e, text)); strings.Contains(out, "acmebank") || strings.Contains(out, user) {
				t.Errorf("%s: %q was sent as %q", name, text, out)
			}
		}
		for _, text := range breaks {
			e, _ := newTestEngine(t)
			learn(e)
			_, rest, _ := strings.Cut(text, `\`)
			if out := hidden(t, e, text); !strings.HasSuffix(out, `\`+rest) {
				t.Errorf("%s: %q was sent as %q", name, text, out)
			}
		}
	}
	// A domain that is an everyday word is hidden with it.
	e, _ := newTestEngine(t)
	hidden(t, e, `[+] ORANGE\jdoe:Harbor!Lamp42`)
	if out := hidden(t, e, `ORANGE\nwilson`); strings.Contains(out, "ORANGE") || strings.Contains(out, "wilson") {
		t.Errorf("sent as %q", out)
	}
	// Another domain, and a password of that name, prove nothing.
	e, _ = newTestEngine(t)
	hidden(t, e, `[+] OTHERBANK\jdoe:ACMEBANK`)
	if out := hidden(t, e, `ACMEBANK\nwilson`); !strings.Contains(out, "nwilson") {
		t.Errorf("sent as %q", out)
	}
}

func TestWindowsLogin_NameLikeAnEscapeLearnedLater(t *testing.T) {
	checkLearnedLater(t, [][3]string{
		{`ACMEBANK\nwilson`, `[+] ACMEBANK\jdoe:Harbor!Lamp42`, "wilson"},
	})
}
