package redact

import (
	"strings"
	"testing"
)

// loginHidden checks that neither name of a login is sent.
func loginHidden(t *testing.T, text string, names ...string) {
	t.Helper()
	e, _ := newTestEngine(t)
	low := strings.ToLower(hidden(t, e, text))
	for _, n := range names {
		if strings.Contains(low, n) {
			t.Errorf("%q was sent as %q", text, low)
		}
	}
}

func unchanged(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

// A user name may start with the letter of a written line break or tab.
func TestWindowsLogin_NameLikeAnEscape(t *testing.T) {
	const h32 = "8846f7eaee8fb117ad06bdd830b7586c"
	for text, user := range map[string]string{
		`SMB 10.20.4.11 445 DC01 [+] ACMEBANK\nwilson:Harbor!Lamp42`:  "wilson",
		`SMB 10.20.4.11 445 DC01 [+] acmebank\nwilson:Harbor!Lamp42`:  "wilson",
		`SMB 10.20.4.11 445 DC01 [+] ACMEBANK\nwhite:Harbor!Lamp42`:   "white",
		`SMB 10.20.4.11 445 DC01 [+] acmebank.com\rlee:Harbor!Lamp42`: "rlee",
		`runas /user:ACMEBANK\tjones cmd`:                             "jones",
		`net use \\10.20.4.11\c$ /user:acmebank\rking`:                "rking",
		`ACMEBANK\nwilson:1104:` + h32 + `:` + h32 + `:::`:            "wilson",
		`whoami: ACMEBANK\nina`:                                       `\nina`,
		"$ whoami\nACMEBANK\\nina":                                    `\nina`,
		"C:\\> whoami\r\nacmebank\\tom\r\n":                           `\tom`,
		`ACMEBANK\\tjones`:                                            "jones",
		`{"user":"ACMEBANK\\nwilson"}`:                                "wilson",
		`User: ACMEBANK\nwilson`:                                      "wilson",
		`-Credential ACMEBANK\rlee`:                                   "rlee",
		`nxc smb 10.20.4.11 -u 'ACMEBANK\nwilson'`:                    "wilson",
	} {
		loginHidden(t, text, "acmebank", user)
	}
	unchanged(t,
		`ERROR\nfailed`, `WARNING\ttab`, `"FOO\nBAR"`, `FOO\nBAR`, `ERROR\\nfailed`, `USER: foo\nbar`, `user = "a\tb"`, `"USER: FOO\nBAR"`,
		`print("[+] Done\nresults: 5")`, `print("[*] Target\nport: 80")`, `echo "[+] finished\nresults: x"`, `"user: jsmith\nrole: dev"`,
		`"Login: JSMITH\npassword: "`, `"-u username\nother"`, `"TITLE\ntext here"`, `"SECTION\n\tname"`, `"SELECT\n  id"`, `"HELLO\nworld"`, `"AELOG\nbarcode"`, `ACMELOG\tbarcode`,
	)
}

func TestWindowsLogin_FirstAndLastName(t *testing.T) {
	for text, user := range map[string]string{
		`ACMEBANK\john.smith logged on to WS01`: "smith",
		`ACMEBANK\jane.roe logged on`:           "roe",
		`ACMEBANK\jane.roe.`:                    "roe",
		`acmebank.com\john.smith added`:         "smith",
		`User: ACMEBANK\john.smith`:             "smith",
		`ACMEBANK\John logged on`:               "john",
		`use ACMEBANK\jdoe to log on`:           "jdoe",
		`ACMEBANK\JaneRoe`:                      "janeroe",
	} {
		loginHidden(t, text, "acmebank", user)
	}
	unchanged(t, `TOOLS\mimikatz.exe`, `LOOT\hashes.txt`, `see LOOT\hashes.txt.`, `SCRIPTS\run.ps1`, `BINARIES\helper.dll`, `LOOT\backup.tar.gz`, `PROJ\main.cpp`, `LOOT\traffic.pcapng`)
}

func TestWindowsLogin_FolderOrNamespace(t *testing.T) {
	unchanged(t,
		`cd Microsoft.NET\Framework64 && dir C:\Windows\Microsoft.NET\Framework64`, `Microsoft.NET\Framework64`,
		`ATLMFC\Include`, `VSTSDB\Deploy`, `POLICY\Secrets`, `namespace ACME\Billing`, `namespace ACME\Billing;`, `use ACME\InvoiceMailer;`, `new ACME\Invoicer()`, `ACME\InvoiceMailer`, `RIGHT\space`, `TRUE\else`,
	)
}
