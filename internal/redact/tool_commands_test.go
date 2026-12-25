package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// However the password of a command is quoted, it is hidden whole and known
// as it is, and the quotes stay.
func TestToolCommands_EveryQuoting(t *testing.T) {
	for _, command := range toolCommands {
		for _, pass := range []string{"Harbor!Lamp42", "HarborLamp42", "Harbor#Lamp$42", "Harbor@Lamp42", "Harbor Lamp!42"} {
			for _, quote := range []string{"", "'", `"`} {
				if quote == "" && strings.ContainsAny(pass, " #$") || quote == `"` && strings.Contains(pass, "$") {
					continue // a shell reads these in another way
				}
				if quote == "" && strings.HasPrefix(command, "ConvertTo") {
					continue // PowerShell wants quotes
				}
				for _, around := range []string{"%", "$ %\n[*] ok", "Bash(%)\n", "+%"} {
					text := strings.Replace(around, "%", withPassword(command, quote+pass+quote), 1)
					e, store := newTestEngine(t)
					out := hidden(t, e, text)
					_, known := store.LookupToken(pass)
					if !known || strings.Contains(out, "Harbor") || strings.Contains(out, "Lamp") || !strings.Contains(out, quote+tokenstore.TokenPasswordPrefix) {
						t.Errorf("%q was sent as %q", text, out)
						break
					}
				}
			}
		}
	}
}
