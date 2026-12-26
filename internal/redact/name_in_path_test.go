package redact

import (
	"strings"
	"testing"
)

// The dot of a folder such as ".ssh" behind a backslash is none of a host: the
// name of a known address in front of it, or behind it, is hidden.
func TestKnownName_NextToADotFolder(t *testing.T) {
	for _, in := range []string{`C:\Users\jane.roe\.ssh\id_rsa`, `C:\\Users\\jane.roe\\.ssh\\id_rsa`, `C:\Users\jane.roe\.aws\credentials`, `\\fs01\home\jane.roe\.vscode`, `D:\profiles\jane.roe\.azure`, `D:\share\jane.roe\.git\config`, `cd jane.roe\.ssh`, `grep "jane.roe\.txt"`,
		`D:\share\jane.roe\.jroe77\x`, "acmebank.com[.]jane.roe", `D:\share\.jane.roe`, `D:\share\.jane.roe\x`, `/home/.jane.roe/x`, `{"p":"C:\\Users\\jane.roe\\.ssh"}`, `C:\Users\Jane.Roe\.ssh`, `7:C:\Users\jane.roe\.config\x`} {
		e, _ := newTestEngine(t)
		mustTokenize(t, e, "mail jane.roe@acmebank.com")
		mustTokenize(t, e, `[+] ACMEBANK\jroe77:Harbor!Lamp7`)
		for range 2 {
			out := mustTokenize(t, e, in)
			if strings.Contains(strings.ToLower(out), "jane.roe") {
				t.Errorf("%q -> %q", in, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q -> %q restored to %q", in, out, back)
			}
			if again := mustTokenize(t, e, out); again != out {
				t.Errorf("%q changes to %q when sent again", out, again)
			}
		}
	}
	for _, in := range []string{`https:\/\/jane.roe\.acmebank\.com`, "jane.roe[.]acmebank[.]com", `jane.roe\.acmebank\.com`, `portal\.jane.roe\.acmebank\.com`, "jane.roe[dot]other-host[dot]net"} {
		e, _ := newTestEngine(t)
		mustTokenize(t, e, "mail jane.roe@acmebank.com")
		if out := mustTokenize(t, e, in); strings.Contains(out, "acmebank") || strings.Contains(out, "other-host") {
			t.Errorf("%q -> %q", in, out)
		}
	}
}
