package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Passwords in the output and on the command line of further tools.
func TestToolPasswords(t *testing.T) {
	for _, tt := range [][2]string{
		{`acmebank.local\mkumar:CLEARTEXT:Monsoon#77`, "Monsoon#77"},
		{"ms-Mcs-AdmPwd: x7#Kp2!vQm9z", "x7#Kp2!vQm9z"}, {`{"ms-mcs-admpwd":"x7#Kp2!vQm9z","x":1}`, "x7#Kp2!vQm9z"}, {`msLAPS-Password: {"n":"Administrator","t":"1dc","p":"Lp#9xQ2!vv"}`, "Lp#9xQ2!vv"},
		{`"msLAPS-Password": "{\"n\":\"Administrator\",\"p\":\"Lp#9xQ2!vv\"}"`, "Lp#9xQ2!vv"},
		{"[+] VALID LOGIN:\t jdoe@acmebank.local:Winter2026!", "Winter2026!"}, {`[ATTEMPT] target 10.1.2.3 - login "root" - pass "toor123" - 1 of 9`, "toor123"},
		{"hydra -l admin -p 'Adm!n2026' ssh://10.1.2.3", "Adm!n2026"}, {"medusa -h 10.1.2.3 -u sa -p Harbor2041 -M mssql", "Harbor2041"},
		{"|     jdoe:Summer2026! => Valid credentials", "Summer2026!"}, {`|     ACMEBANK\jdoe:Summer2026! - Valid credentials`, "Summer2026!"},
		{`[+] 10.1.2.3:445 - Success: '.\admin:Adm!n2027' Administrator`, "Adm!n2027"}, {"msf6 > set SMBPass Adm!n2028", "Adm!n2028"}, {"SMBPass => Adm!n2028", "Adm!n2028"}, {"set PASSWORD Hunter#22", "Hunter#22"},
		{"\t\tusername jdoe\n\t\tpassword Summer2026!\n", "Summer2026!"}, {"Credential : SqlSvc!2026", "SqlSvc!2026"},
		{"net user bob Harbor2060 /add", "Harbor2060"}, {`net.exe user bob "Harbor 2060" /domain`, "Harbor 2060"}, {"net user bob Harbor!2060", "Harbor!2060"},
		{"changepasswd.py acmebank/jdoe@10.1.2.3 -newpass N3wPass!x", "N3wPass!x"}, {"addcomputer.py -computer-name 'WS$' -computer-pass 'Passw0rd!23' acmebank/jdoe", "Passw0rd!23"},
		{"bloodyAD --host 10.1.2.3 set password svc_web 'Zx9!newPass'", "Zx9!newPass"}, {"net rpc password svc_web 'Rpc!Pass9' -U x", "Rpc!Pass9"},
		{`psexec \\ws02 -u ACMEBANK\admin -p Harbor2063 cmd`, "Harbor2063"}, {`PsExec64.exe \\ws02 -u admin -p "Harbor 2063" cmd`, "Harbor 2063"}, {`schtasks /create /tn x /ru ACMEBANK\svc /rp Harbor2064 /tr y`, "Harbor2064"},
		{"description: Temp pass: Welcome@123", "Welcome@123"}, {"Default password Acme!2026", "Acme!2026"}, {"pw: Welcome2026!", "Welcome2026!"},
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, tt[0]); strings.Contains(out, tt[1]) || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
		if out := hidden(t, e, "again "+tt[1]+" here"); strings.Contains(out, tt[1]) {
			t.Errorf("%q is not hidden on its own later", tt[1])
		}
	}
	for _, text := range []string{
		"net user bob /domain", "net user /domain", "net user administrator /active:yes", "net user bob * /add", "SET PASSWORD FOR bob", "set password policy", "set PASSWORD_MIN 8", "first pass: Loop2Unroll", "pass: 12/13",
		"password required", "password (hex)", "Credential : None", "default password policy", "Default password is unset", "ms-Mcs-AdmPwdExpirationTime: 133500000000000000", "hydra -P rockyou.txt -p", "hydra -L users.txt -P pass.txt ssh://10.1.2.3",
		"new password must have 8 chars", "psexec.py -port 445", "schtasks /query /fo LIST", "-newpass $NEWPASS", "temp pass: ok", "  password string", "pw: none", "nmap -p 445 host",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
