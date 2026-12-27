package redact

import (
	"slices"
	"strings"
	"testing"
)

// What is hidden everywhere later must not be a word that is everywhere. For
// each type that is, words, products, users of a passwd file and names in
// code are put where the type is found, and have to be readable after.
func TestKnownValues_NoEverydayValues(t *testing.T) {
	words := []string{"Winter", "Welcome", "SECURITY", "Management", "production", "backup", "Service", "database"}
	products := []string{"veeam", "splunk", "zabbix", "jira", "sharepoint", "kubernetes", "jenkins", "gitlab", "grafana", "nagios", "oracle", "docker", "ansible", "terraform", "Veeam", "SPLUNK", "Kubernetes", "VMware", "Citrix", "Splunk2"}
	users := []string{"root", "daemon", "nobody", "www-data", "systemd-network", "postgres", "mysql", "sshd", "syslog", "messagebus", "administrator", "Administrator", "Guest", "krbtgt"}
	code := []string{"Ed25519PrivateKey", "X509Certificate2", "AES256Key", "generateAES256Key"}
	behindALabel := []string{"challengePassword", "sAMAccountName", "user_password", "0x0003", "0xc000018a"} // a user may be called janeRoe
	hash := "8846f7eaee8fb117ad06bdd830b7586c"
	forms := map[string][]string{
		"password": {`tool -u bob --password "%"`, "evil-winrm -i 10.20.4.11 -u bob -p %", `"password": "%"`, "password: %", "mysql -u root -p% erp", "<password>%</password>", "sshpass -p % ssh x", "net user bob % /add", "https://bob:%@portal.acmebank.com/", "psexec.py ACMEBANK/bob:%@10.20.4.11", "DB_PASSWORD=%",
			"postgres://app:%@db01.acmebank.com/erp", "Server=db01;User Id=sa;Password=%;", "logged in as %", "logged in with %", "the password is %", "bob:%:1104:" + hash + ":" + hash + ":::", "%:x:1000:1000:x:/home/x:/bin/bash", "%:*:19000:0:99999:7:::", "7:%:x:0:0:x:/root:/bin/bash", "%:500:" + hash + ":" + hash + ":::"},
		"token":      {"JWT_SECRET=%", "private_key: %", "client_secret = %", "signing_key = %()", "session_key: % = x", "api_key=%", "Authorization: Bearer %"},
		"login":      {`CORP\%`, `[+] ACMEBANK\%:Harbor!Lamp7`, `%\bob`, `runas /user:ACMEBANK\%`, `ACMEBANK\%:1104:` + hash + ":" + hash + ":::", "whoami\n" + `acmebank\%`, `User: ACMEBANK\%`, `[+] %\jdoe:Harbor!Lamp7`},
		"tenant":     {"%.com and https://%.sharepoint.com/", "https://%.slack.com and %.com"},
		"email name": {"%@acmebank.com"},
	}
	for kind, templates := range forms {
		for _, form := range templates {
			for _, word := range slices.Concat(words, products, users, code, behindALabel) {
				if word == "Splunk2" && kind == "password" || kind == "tenant" && slices.Contains(code, word) || kind != "password" && kind != "token" && slices.Contains(behindALabel, word) {
					continue // one with a digit can well be a password, and hosts are no code
				}
				e, _ := newTestEngine(t)
				mustTokenize(t, e, strings.ReplaceAll(form, "%", word))
				if err := e.SaveReply("ls /home/"+word, mustTokenize(t, e, "ls /home/"+word)); err != nil {
					t.Fatal(err)
				}
				for _, later := range []string{"the " + word + " server is up", "import " + word, `"` + word + `"`} {
					if out := mustTokenize(t, e, later); out != later {
						t.Errorf("%s, after %q: %q -> %q", kind, strings.ReplaceAll(form, "%", word), later, out)
						break
					}
				}
			}
		}
	}
}
