package redact

import "testing"

func TestPrivateKey_CutOffAndPuTTY(t *testing.T) {
	const l1, l2 = "MIIEowIBAAKCAQEAwJ8Qx1Zk2mV3nB4pL5rT6sY7uW8xA9bC0dE1fG2hI3jK4lM5", "nO6pQ7rS8tU9vW0xY1zA2bC3dE4fG5hI6jK7lM8nO9pQ0rS1tU2vW3xY4zA5bC6d"
	const begin = "-----BEGIN RSA PRIVATE KEY-----"
	gone := []string{l1, l2}
	runLeakCases(t, []leakCase{
		{"head", begin + "\n" + l1 + "\n" + l2 + "\n", gone, nil},
		{"then prose", begin + "\n" + l1 + "\n" + l2 + "\n\nThe file was cut.", gone, []string{"The file was cut."}},
		{"encrypted", begin + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0102\n\n" + l1 + "\n" + l2, gone, nil},
		{"line numbers", "     1→" + begin + "\n     2→" + l1 + "\n     3→" + l2 + "\n", gone, nil},
		{"cat -n", "     1\t" + begin + "\n     2\t" + l1 + "\n     3\t" + l2 + "\n", gone, nil},
		{"in JSON", `{"key":"` + begin + `\n` + l1 + `\n` + l2 + `"}`, gone, []string{`"}`}},
		{"ppk", "Public-Lines: 1\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ\nPrivate-Lines: 2\n" + l1 + "\n" + l2 + "\nPrivate-MAC: 00", gone, []string{"Public-Lines: 1\nAAAAB3", "Private-MAC: 00"}},
	})
	runLeakCases(t, same(`if strings.HasPrefix(s, "`+begin+`") { return parse(s) }`))
}
