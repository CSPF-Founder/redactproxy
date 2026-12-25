package redact

import (
	"strings"
	"testing"
)

func TestWindowsLogin(t *testing.T) {
	for _, text := range []string{
		`Access for ACMEBANK\jdoe was granted.`, `(ACMEBANK\jdoe)`, `{"owner":"ACMEBANK\\jdoe"}`, `SMB 10.0.0.5 445 DC01 [+] acmebank\jdoe:Winter2024x (Pwn3d!)`,
		`[-] ACMEBANK\jdoe:x STATUS_LOGON_FAILURE`, `User name: acmebank\jdoe`, `runas /user:acmebank\jdoe cmd`, "C:\\> whoami\r\nacmebank\\jdoe\r\n", "$ whoami /all\nacmebank\\jdoe",
		`acmebank\jdoe:1105:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::`, `-Credential acmebank\jdoe`, `"username": "acmebank\\jdoe"`,
		`jdoe::ACMEBANK:1122334455667788:0102030405060708090a0b0c0d0e0f10:0101000000000000`, `svc runs as ACMEBANK\jdoe.`, `ACMEBANK\jdoe, ACMEBANK\administrator`,
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, text)
		if low := strings.ToLower(out); strings.Contains(low, "acmebank") || strings.Contains(low, "jdoe") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	e, _ := newTestEngine(t)
	first := hidden(t, e, `[+] ACMEBANK\jdoe:Winter2024x`)
	dom, user, _ := strings.Cut(strings.TrimPrefix(strings.SplitN(first, ":", 2)[0], "[+] "), `\`)
	// Everywhere afterwards, as whole words, with the same placeholders.
	for text, want := range map[string]string{
		`the ACMEBANK domain`: "the " + dom + " domain", `C:\Users\jdoe\Desktop`: `C:\Users\` + user + `\Desktop`, `net user jdoe`: "net user " + user, `ACMEBANK\svc_sql2`: dom + `\`,
	} {
		if out := hidden(t, e, text); !strings.Contains(out, want) {
			t.Errorf("%q was sent as %q, want %q in it", text, out, want)
		}
	}
	for _, text := range []string{"myjdoe jdoe2 jdoe_x x-jdoe", "ACMEBANKING XACMEBANK"} {
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	// Common names stay readable, and an everyday word is hidden only
	// where it is a login.
	e, _ = newTestEngine(t)
	if out := hidden(t, e, `[+] ACMEBANK\Administrator:Winter2024x`); !strings.Contains(out, `\Administrator:`) || strings.Contains(out, "ACMEBANK") {
		t.Errorf("sent as %q", out)
	}
	if out := hidden(t, e, `[+] ACMEBANK\mark:Winter2024x and mark the end`); strings.Contains(out, `\mark:`) || !strings.Contains(out, "mark the end") {
		t.Errorf("sent as %q", out)
	}
	// The domain as a full name.
	if out := hidden(t, e, `acmebank.com\svc_backup`); strings.Contains(out, "acmebank") || strings.Contains(out, "svc_backup") {
		t.Errorf("sent as %q", out)
	}
}

func TestWindowsLogin_NotOne(t *testing.T) {
	for _, text := range []string{
		`NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, `WORKGROUP\guest`, `HKLM\Software`, `HKCU\Environment`, `SOFTWARE\Microsoft`, `SYSTEM\CurrentControlSet`, `SAM\Domains`,
		`SECURITY\Policy`, `IIS APPPOOL\DefaultAppPool`, `NT SERVICE\MSSQLSERVER`, `C:\WINDOWS\system32`, `\\FILESRV\share`, `C:\ACME\jdoe`, `ERROR\nfailed`, `FOO\tbar`, `"LINE\r\nnext"`,
		`TCP\IP`, `SRC\main.c`, `INCLUDE\stdio.h`, `[A-Z]\w+`, `(ABC\d+)`, `DOMAIN\user`, `DOMAIN\username`, `EXAMPLE\jdoe\x`, `github.com\pkg\errors`, `foo\bar`, `src\utils`, `node_modules\foo`,
		`USER: foo\nbar`, `user = "a\tb"`, `\ALPHA\beta`, `printf("ERROR\n")`, `README\foo.md`, `path = LIB\site-packages`, `user_path=home\projects`,
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
