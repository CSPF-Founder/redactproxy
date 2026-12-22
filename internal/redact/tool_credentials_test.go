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
