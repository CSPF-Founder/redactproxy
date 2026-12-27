package redact

import (
	"strings"
	"testing"
)

func TestLoginLinePasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"pwned", `[+] ACMEX\alice:Summer2024! (Pwn3d!)`, []string{"Summer2024!", "ACMEX", "alice"}, []string{`[+] `, " (Pwn3d!)"}},
		{"full line", `SMB  10.1.2.3  445  DC01  [+] corp.local\alice:P@ss:w0rd`, []string{"P@ss", "w0rd", "alice"}, nil},
		{"failed", `[-] CORP\bob:Winter STATUS_LOGON_FAILURE`, []string{"Winter"}, []string{"STATUS_LOGON_FAILURE"}},
		{"in JSON", `{"out":"[+] CORP\\bob:Summer2024!\nSMB done"}`, []string{"Summer2024!"}, []string{"SMB done"}},
		{"colour", "[+] CORP\\bob:Summer2024!\x1b[0m", []string{"Summer2024!"}, []string{"\x1b[0m"}},
		{"later without its label", "[+] CORP\\bob:Summer2024!\nlogin with Summer2024! worked", []string{"Summer2024!"}, nil},
	})
	runLeakCases(t, same(`[+] Found C:\Users: 3 entries`))
	runLeakCases(t, []leakCase{
		{"variable", `[+] CORP\bob:$PASS`, []string{"bob"}, []string{":$PASS"}},
		{"no password", `[-] CORP\bob: no such user`, []string{"bob"}, []string{": no such user"}},
	})
}

func TestToolFlagPasswords(t *testing.T) {
	gone := []string{"Summer"}
	runLeakCases(t, []leakCase{
		{"evil-winrm", "evil-winrm -i dc -u alice -p 'Summer 2024!'", []string{"Summer", "2024!"}, []string{"-u alice -p '"}},
		{"nxc", "nxc smb dc -u alice -p Summer,2024 --shares", []string{"Summer", "2024"}, []string{" --shares"}},
		{"letters only", "netexec ldap dc -u a -p Summer", gone, nil},
		{"certipy", "certipy find -u a -password Summer2024 -dc-ip x", gone, nil},
		{"continued line", "crackmapexec smb dc \\\n  -u a \\\n  -p \"Summer2024!\"", gone, nil},
		{"in JSON", `{"command":"smbmap -H dc -u a -p \"Summer2024!\" -R"}`, gone, []string{`\" -R"`}},
	})
	runLeakCases(t, same(
		"nmap -p 8080 dc", "ssh -p 2222 dc", "docker run -p 8080:80 nxcimage",
		"nxc smb dc -u users.txt -p passwords.txt", `nxc smb dc -u a -p "$PASS"`, "nxc smb dc -u a -p <password>",
		"nxc smb dc -u a -H x; nmap -p 1234 dc", "evil-winrm -i dc -u a -P 5986",
		"nxc smb dc -u a -p ''", "nxc smb dc -u a -p PASSWORD",
	))
}

func TestImpacketTargetPasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"host", "secretsdump.py corp/alice:Summer2024!@10.1.2.3", []string{"Summer2024!", "10.1.2.3"}, []string{"corp/alice:"}},
		{"at sign inside", "psexec.py 'corp/alice:P@ss w0rd'@10.1.2.3", []string{"P@ss w0rd"}, nil},
		{"at sign, one word", "impacket-wmiexec corp/alice:P@ssw0rd@dc", []string{"P@ss", "w0rd"}, []string{"@dc"}},
		{"no domain", "impacket-mssqlclient sa:Summer2024@dc -windows-auth", []string{"Summer2024"}, []string{" -windows-auth"}},
		{"no host", "GetUserSPNs.py corp/alice:Summer2024 -dc-ip x -request", []string{"Summer2024"}, []string{" -dc-ip x -request"}},
		{"options first", "python3 getTGT.py -dc-ip x 'corp/alice:Summer 2024'", []string{"Summer 2024"}, nil},
		{"host with a public suffix", "smbclient.py corp/alice:Summer2024@dc01.corpx.com", []string{"Summer2024", "corpx"}, nil},
	})
	runLeakCases(t, same(
		"secretsdump.py corp/alice@dc -no-pass", "getST.py -spn MSSQLSvc/sql:1433 corp/svc -no-pass",
		"secretsdump.py corp/alice:$PASS@dc", "secretsdump.py domain/user:password@host",
		"run.py nginx:latest@sha256", "see services.py line 12: it returns user@host",
	))
}

func TestSshpassPasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"quoted", "sshpass -p 'Summer 2024!' ssh root@dc", []string{"Summer", "2024!"}, []string{"' ssh "}},
		{"joined", "sshpass -pSummer2024 ssh -p 2222 dc", []string{"Summer2024"}, []string{"-p 2222"}},
		{"verbose", "sshpass -v -p Summer2024 scp a dc:", []string{"Summer2024"}, nil},
	})
	runLeakCases(t, same("sshpass -p <PASS> ssh dc", `sshpass -p "$PASS" ssh dc`, "sshpass -p '{password}' ssh dc", "sshpass -f file ssh -p 2222 dc", "sshpass -e ssh dc"))
}

func TestElementPasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"plain", "<password>Summer2024!</password>", []string{"Summer2024!"}, []string{"<password>", "</password>"}},
		{"letters", "<DbPassword>changeme</DbPassword>", []string{"changeme"}, nil},
		{"attribute", `<ns:pwd type="x"> Summer 2024 </ns:pwd>`, []string{"Summer 2024"}, []string{`"> `, " </ns:pwd>"}},
		{"unattend", "<Password>\n  <Value>Summer2024</Value>\n  <PlainText>true</PlainText>", []string{"Summer2024"}, []string{"<PlainText>true<"}},
		{"entity", "<password>Summer&amp;2024</password>", []string{"Summer", "2024"}, nil},
		{"in JSON", `{"x":"<password>Summer2024!<\/password>"}`, []string{"Summer2024!"}, nil},
	})
	runLeakCases(t, same("<password>${db.password}</password>", "<password>string</password>", "<password></password>",
		"<password>#{pw}</password>", "<passwordPolicy>strict</passwordPolicy>", "<b>password</b> reset</a>"))
}

func TestAttributePasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"web.config", `<add key="DbPassword" value="Summer2024!" />`, []string{"Summer2024!"}, []string{`key="DbPassword" value="`, `" />`}},
		{"single quotes", `<property name='db.password' value='Summer "2024"'/>`, []string{"Summer"}, nil},
		{"form field", `<input type="hidden" name="user_password" id="p" value="Summer2024">`, []string{"Summer2024"}, nil},
		{"in JSON", `{"x":"<add key=\"DbPassword\" value=\"Summer2024!\" />"}`, []string{"Summer2024!"}, nil},
	})
	runLeakCases(t, same(
		`<input type="submit" name="change_password" value="Change password">`, `<input name="change_password" value="Change it" type="submit">`,
		`<add key="showPassword" value="true"/>`, `<add key="DbPassword" value="${DB_PW}"/>`,
		`<add key="passwordFormat" value="Hashed"/>`, `<input name="password" value="">`,
	))
}

// TestToolCredentials_Wrapped puts each form inside the escaping and
// quoting of the wrapper table: none may leak, and all must restore.
func TestToolCredentials_Wrapped(t *testing.T) {
	const pw = "Summer2024!x"
	for _, in := range []string{
		`[+] CORP\bob:` + pw + ` (Pwn3d!)`,
		"evil-winrm -i dc -u alice -p " + pw,
		"evil-winrm -i dc -u alice -p '" + pw + "' -s x",
		"secretsdump.py corp/alice:" + pw + "@dc",
		"sshpass -p '" + pw + "' ssh dc",
		"<password>" + pw + "</password>",
		`<add key="DbPassword" value="` + pw + `" />`,
		"X-CSRF-Token: 9f8a7b6c5d4e3f2a1b0c" + pw,
		"tel +14152670137",
	} {
		for _, w := range wrappers {
			e, _ := newTestEngine(t)
			wrapped := w.wrap(in)
			out, err := e.Tokenize(wrapped)
			if err != nil {
				t.Fatal(err)
			}
			// A "+" for a space is not decoded; see wrapperGaps.
			gap := w.name == "URL-encoded" && strings.Contains(in, " ") && !strings.HasPrefix(in, "X-CSRF") && !strings.HasPrefix(in, "tel")
			if leaked := strings.Contains(out, "Summer2024") || strings.Contains(out, "4152670137"); leaked != gap {
				t.Errorf("%s: leaked=%v, a known gap=%v in %q", w.name, leaked, gap, out)
			}
			if back := e.Detokenize(out); back != wrapped {
				t.Errorf("%s: restored\n     %q\nwant %q", w.name, back, wrapped)
			}
			if again, err := e.Tokenize(out); err != nil || again != out {
				t.Errorf("%s: tokenized again\n     %q\nwant %q", w.name, again, out)
			}
		}
	}
}
