package redact

import "testing"

func TestLoginLinePasswords(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"pwned", `[+] ACMEX\alice:Summer2024! (Pwn3d!)`, []string{"Summer2024!"}, []string{`[+] ACMEX\alice:`, " (Pwn3d!)"}},
		{"full line", `SMB  10.1.2.3  445  DC01  [+] corp.local\alice:P@ss:w0rd`, []string{"P@ss", "w0rd"}, []string{`\alice:`}},
		{"failed", `[-] CORP\bob:Winter STATUS_LOGON_FAILURE`, []string{"Winter"}, []string{"STATUS_LOGON_FAILURE"}},
		{"in JSON", `{"out":"[+] CORP\\bob:Summer2024!\nSMB done"}`, []string{"Summer2024!"}, []string{"SMB done"}},
		{"colour", "[+] CORP\\bob:Summer2024!\x1b[0m", []string{"Summer2024!"}, []string{"\x1b[0m"}},
		{"later without its label", "[+] CORP\\bob:Summer2024!\nlogin with Summer2024! worked", []string{"Summer2024!"}, nil},
	})
	runLeakCases(t, same(`[+] CORP\bob:$PASS`, `[+] Found C:\Users: 3 entries`, `[-] CORP\bob: no such user`))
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
