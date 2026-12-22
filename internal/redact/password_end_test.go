package redact

import (
	"strings"
	"testing"
)

// The value learned from an escaped text must be the password alone, or
// the same password is not recognized in a later text.
func TestPasswordInEscapedText_ThenBare(t *testing.T) {
	const pw = "Winter2025!"
	for _, in := range []string{
		`{\"cmd\":\"password=Winter2025!\"}`,
		`{\\\"cmd\\\":\\\"password=Winter2025!\\\"}`,
		`"env":"DB_PASSWORD=Winter2025!\nDB_HOST=x"`,
		`"env":"DB_PASSWORD=Winter2025!\r\nDB_HOST=x"`,
		`"env":"DB_PASSWORD=Winter2025!\\nDB_HOST=x"`,
		`"env":"DB_PASSWORD=Winter2025!\\r\\nDB_HOST=x"`,
		`"out":"password: Winter2025!\n"`,
		`"out":"password: Winter2025!\n\nnext"`,
		`"out":"password: Winter2025!\nConnected to the host"`,
		`"out":"password: Winter2025!\tuser: bob"`,
		`"cs":"Server=db;User Id=sa;Password=Winter2025!\nNext=1"`,
		`{\"cs\":\"Server=db;User Id=sa;Password=Winter2025!\"}`,
		`{\"cs\":\"Server=db;Uid=sa;Pwd=Winter2025!;Database=x\"}`,
		`{\"cmd\":\"netexec smb h -u bob -p Winter2025!\"}`,
		`"cmd":"evil-winrm -i h -u bob -p Winter2025!\nls"`,
		`{\"out\":\"[+] CORP\\bob:Winter2025!\"}`,
		`"out":"[+] CORP\\bob:Winter2025!\nSMB h 445"`,
		`{"out":"[+] CORP\\bob:Winter2025!"}`,
		`{\"cmd\":\"sshpass -p Winter2025! ssh h\"}`,
		`{\"u\":\"postgres://app:Winter2025!@db.acmebank.com:5432\"}`,
		`"env":"URL=postgres://app:Winter2025!@db.acmebank.com:5432\nMAIL=a@acmebank.com"`,
	} {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "Winter") {
			t.Errorf("%s: left in %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("restored %q, want %q", back, in)
		}
		if out, _ = e.Tokenize("then use " + pw + " to log in"); strings.Contains(out, pw) {
			t.Errorf("%s: the bare password is sent later", in)
		}
	}
	runLeakCases(t, []leakCase{
		{"backslash inside", `password=Win\ter2025! x`, []string{`Win\ter2025!`, "2025"}, []string{"password=", " x"}},
		{"line break letter inside", `password=Win\nter2025! x`, []string{"Win", "2025"}, nil},
		{"tool", `netexec smb h -u bob -p Win\ter2025! --shares`, []string{"Win", "2025"}, []string{" --shares"}},
		{"login line", `[+] CORP\bob:Win\ter2025!`, []string{"Win", "2025"}, nil},
	})
}
