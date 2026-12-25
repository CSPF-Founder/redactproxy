package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// secretsdump prints a service's login on a line of its own.
func TestWindowsLoginLine_Password(t *testing.T) {
	for _, text := range []string{
		`ACMEBANK\svc_sql:Harbor!Lamp42`, "[*] _SC_MSSQLSERVER \nACMEBANK\\svc_sql:Harbor!Lamp42\n[*] Cleaning up...", "acmebank.com\\svc_sql:Harbor!Lamp42\r\n",
		`ACMEBANK\nwilson:Harbor!Lamp42`,
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, text)
		if low := strings.ToLower(out); strings.Contains(low, "acmebank") || strings.Contains(low, "svc_sql") || strings.Contains(low, "wilson") || strings.Contains(out, "Harbor") || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	for _, text := range []string{
		`SRC\main.c:Line42Error`, `src\utils:Build2024x`, `HKLM\Software:Value12X`, `ACMEBANK\svc_sql: see Harbor!Lamp42`, `ERROR\nfailed:Code42X!`,
		`ACMEBANK\DC01$:aes256-cts-hmac-sha1-96:4f3c2b1a`, `ACMEBANK\svc_sql:unknown`, `ACMEBANK\svc_sql:SomeName`,
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
