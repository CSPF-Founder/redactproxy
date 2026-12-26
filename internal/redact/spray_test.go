package redact

import "testing"

func TestCommands_KerbruteAndNetUserAdd(t *testing.T) {
	const pw = "Harbor!Lamp51"
	var cases []leakCase
	for _, in := range []string{"kerbrute passwordspray users.txt '" + pw + "'", "kerbrute passwordspray -d acmebank.com users.txt " + pw, "./kerbrute_linux_amd64 passwordspray --dc 10.0.0.5 -d acmebank.com users.txt " + pw + " -v", "kerbrute passwordspray users.txt " + pw + " -d acmebank.com --safe",
		"kerbrute -d acmebank.com passwordspray -t 10 users.txt \"" + pw + "\"", "kerbrute.exe passwordspray --domain=acmebank.com users.txt " + pw + "; ls", "net user /add bob " + pw, "net user /add /domain bob " + pw, "net.exe user /add bob \"" + pw + "\"", "NET USER /ADD bob " + pw, "3:net user /add bob " + pw + " /domain", "net user /add bob harborlamp"} {
		secret := pw
		if in == "net user /add bob harborlamp" {
			secret = "harborlamp"
		}
		cases = append(cases, leakCase{in, in, []string{secret}, []string{"b"}})
	}
	runLeakCases(t, append(cases, leakCase{"letters", "kerbrute passwordspray users.txt harborlamp", []string{"harborlamp"}, []string{"users.txt"}}))
	runLeakCases(t, same("kerbrute passwordspray users.txt", "kerbrute passwordspray --user-as-pass users.txt", "kerbrute passwordspray users.txt $PASS1", "kerbrute userenum users.txt out7.txt", "net user /add bob", "net user /add bob /domain", "net user /add bob *", "net user /domain bob\nThe request7 is"))
}
