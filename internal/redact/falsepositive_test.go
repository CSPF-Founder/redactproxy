package redact

import (
	"strings"
	"testing"
)

// The cases below are values real sessions redacted that hold nothing to
// protect. Each fix keeps the real values next to them redacted; those
// are checked too.

func tokenizeFresh(t *testing.T, in string) string {
	t.Helper()
	e, _ := newCorpusEngine(t)
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func checkLeftAlone(t *testing.T, cases []string) {
	t.Helper()
	for _, in := range cases {
		if out := tokenizeFresh(t, in); out != in {
			t.Errorf("redacted, but holds nothing to protect:\n  in:  %q\n  out: %q", in, out)
		}
	}
}

func checkRedacted(t *testing.T, cases map[string]string) {
	t.Helper()
	for in, real := range cases {
		if out := tokenizeFresh(t, in); strings.Contains(out, real) {
			t.Errorf("%q went out in clear:\n  in:  %q\n  out: %q", real, in, out)
		}
	}
}

// Real Aadhaar numbers never start with 0 or 1; 12 digits that do and
// happen to pass the checksum (1 in 10 do) are something else.
func TestAadhaar_LeadingZeroOrOneIsNotAadhaar(t *testing.T) {
	checkLeftAlone(t, []string{"ref 1232 1233 1234", "id 0720 2148 4375", "155855108733"})
	checkRedacted(t, map[string]string{"Aadhaar: 2406 2412 2506": "2406 2412 2506"})
}

// Code that builds a key between the PEM markers holds no key; a real
// key, even split across concatenated strings, is still redacted.
func TestPEM_CodeBetweenMarkersLeftAlone(t *testing.T) {
	checkLeftAlone(t, []string{
		`var t="-----BEGIN RSA PRIVATE KEY-----\n";return(t+=e.wordwrap(this.getPrivateBaseKeyB64())+"\n")+"-----END RSA PRIVATE KEY-----"`,
	})
	const body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDwxcm"
	checkRedacted(t, map[string]string{
		"-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----":                 body,
		`k = "-----BEGIN PRIVATE KEY-----\n" + "` + body + `" + "\n-----END PRIVATE KEY-----"`: body,
	})
}

// Windows cabinet files are file names, like .py and .md; a real .cab
// host with any URL context is still a host.
func TestDomain_CabFileLeftAlone(t *testing.T) {
	checkLeftAlone(t, []string{"Downloading en.cab and de-de.cab", "expand kb5005565-x64.cab"})
	checkRedacted(t, map[string]string{
		"https://cdn.mytaxi.cab/x": "mytaxi",
		"www.mytaxi.cab":           "mytaxi",
		"api.mytaxi.cab":           "mytaxi",
	})
}

// "this.email", "self.host", "window.top": attribute access on a
// language or browser object. A longer name starting with one of those
// words can be a real host and is still redacted.
func TestDomain_CodeObjectAccessLeftAlone(t *testing.T) {
	checkLeftAlone(t, []string{
		"if (this.email) self.host = window.top; location.host = x",
		"t0 = performance.now; d = datetime.date; navigator.online",
	})
	checkRedacted(t, map[string]string{
		"see location.acmecorp-fixture.com": "acmecorp-fixture",
		"self.service.acmecorp-fixture.io":  "acmecorp-fixture",
		"this.acmecorp-fixture.email x":     "acmecorp-fixture",
	})
}

// 0.0.0.0/8 is "this network": the bind-all address, never a host.
func TestIPv4_ThisNetworkLeftAlone(t *testing.T) {
	checkLeftAlone(t, []string{"listen on 0.0.0.0:8080", "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN"})
}

// An SNMP OID has 6+ numbers and only its first four fit an address;
// tcpdump's "address.port" has 5 and must stay redacted.
func TestIPv4_SNMPOIDLeftAloneTcpdumpPortRedacted(t *testing.T) {
	checkLeftAlone(t, []string{"OID 1.3.6.1.4.1.311.21.8", "snmpwalk .1.3.6.1.2.1.1.1.0 = STRING: x"})
	checkRedacted(t, map[string]string{
		"10.20.30.5.443 > 10.20.31.6.51234: Flags [S]": "10.20.3",
	})
}
