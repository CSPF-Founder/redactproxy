package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// toolCommands are command lines with a password at "%".
var toolCommands = []string{
	"impacket-secretsdump acmebank.com/bob:%@10.20.4.11", "psexec.py ACMEBANK/bob:%@10.20.4.11 whoami", "GetUserSPNs.py acmebank.com/bob:% -dc-ip 10.20.4.11 -request", "wmiexec.py bob:%@10.20.4.11", "getTGT.py acmebank.com/bob:%",
	"changepasswd.py acmebank/bob@10.20.4.11 -newpass %", "addcomputer.py -computer-name x -computer-pass % acmebank/bob", "evil-winrm -i 10.20.4.11 -u bob -p %", "nxc smb 10.20.4.11 -u bob -p % --shares", "netexec ldap 10.20.4.11 -u bob -p %", "crackmapexec smb 10.20.4.0/24 -u bob -p %",
	"smbmap -H 10.20.4.11 -u bob -p %", "certipy find -u bob@acmebank.com -p % -dc-ip 10.20.4.11", "certipy-ad req -u bob@acmebank.com -p %", "bloodhound-python -u bob -p % -d acmebank.com", "ldapdomaindump -u 'ACMEBANK\\bob' -p % 10.20.4.11",
	"hydra -l bob -p % ssh://10.20.4.11", "medusa -h 10.20.4.11 -u bob -p % -M smbnt", "bloodyAD -u bob -p % --host 10.20.4.11 get object x", "bloodyAD --host 10.20.4.11 set password bob %", "sshpass -p % ssh bob@10.20.4.11", "sshpass -p% ssh bob@10.20.4.11",
	"curl -u bob:% https://portal.acmebank.com/", "curl --user bob:% https://portal.acmebank.com/", "mysql -h 10.20.4.11 -u root -p% erp", "mysqldump -u root -p% erp", "xfreerdp /v:10.20.4.11 /u:bob /p:%", "xfreerdp3 /u:bob /p:% /v:10.20.4.11", "rdesktop -u bob -p % 10.20.4.11",
	"cmdkey /add:fs01 /user:bob /pass:%", `net use \\10.20.4.11\x % /user:bob`, `net use \\10.20.4.11\x /user:bob %`, "net user bob % /add", "net rpc password bob % -U admin", "smbclient //10.20.4.11/x -U bob%%", "rpcclient -U bob%% 10.20.4.11",
	"redis-cli -h 10.20.4.11 -a % ping", "redis-server --requirepass %", `psexec \\ws02 -u bob -p % cmd`, "schtasks /create /tn x /ru bob /rp % /tr y", "sqlplus scott/%@db01.acmebank.com", "ldapsearch -x -H ldap://10.20.4.11 -D cn=bob -w % -b dc=x", "ldapwhoami -x -w % -D cn=bob", "ldappasswd -x -w % -s % cn=bob",
	"SSHPASS=% sshpass -e ssh x", "PGPASSWORD=% psql -h 10.20.4.11", "mysql --password=% -u root", "nxc smb 10.20.4.11 -u bob --password %", "ConvertTo-SecureString % -AsPlainText -Force", "tool --user bob --pass=%", "set SMBPass %",
}

// withPassword puts one into a command. "%%" is a "%" of the command's own.
func withPassword(command, pass string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(command, "%%", "\x00%"), "%", pass), "\x00", "%")
}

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
