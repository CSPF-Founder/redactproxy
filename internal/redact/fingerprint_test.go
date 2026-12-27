package redact

import (
	"strings"
	"testing"
)

func TestMAC_NotInAFingerprint(t *testing.T) {
	pairs := strings.Repeat("a4:1f:72:0b:d9:3c:8e:27:", 4)
	sha256, sha1, md5 := pairs[:95], pairs[:59], pairs[:47]
	runLeakCases(t, same(
		"SHA256 Fingerprint="+strings.ToUpper(sha256), "sha1 "+sha1, "MD5:"+md5, "12:"+sha1, `{"fp":"`+sha256+`"}`,
		"Serial Number:\n    "+pairs[:53], "Modulus:\n    00:"+pairs[:42]+"\n    "+pairs[:45]+"\n    "+pairs[:17], "Signature:\n         "+pairs[:53]+":\n         "+pairs[:20]+"\n",
	))
	const mac = "00:50:56:b9:1c:7e"
	var cases []leakCase
	for _, in := range []string{mac, "12:" + mac, "arp.txt:12:" + mac, "arp.txt:3:" + mac, "lladdr " + mac + " REACHABLE", "MAC:" + mac + ".", "id 01:" + mac, mac + ":up", mac + "\n" + mac, "x " + mac + ":\n  y"} {
		cases = append(cases, leakCase{in, in, []string{"50:56", "b9:1c"}, nil})
	}
	// With the number of a line or a client's type in front it is the same one.
	runLeakCases(t, cases)
	e, _ := newTestEngine(t)
	want := mustTokenize(t, e, mac)
	for _, before := range []string{"12:", "a.txt:12:", "id 01:"} {
		if out := mustTokenize(t, e, before+mac); out != before+want {
			t.Errorf("%q -> %q, and the address is %q", before+mac, out, want)
		}
	}
}
