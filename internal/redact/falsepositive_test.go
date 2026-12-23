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

// Address-shaped versions stay readable for CVE matching, and only when
// written as a version; an address after the same words elsewhere, or
// one whose network is a real one in the session, is still redacted.
func TestIPv4_VersionNumberLeftReadable(t *testing.T) {
	checkLeftAlone(t, []string{
		"Oracle Database version 11.2.0.4",
		"Version: 10.3.6.0",
		"WebLogic <= 12.2.1.3 is affected",
		"Struts: fixed in 2.3.15.1",
		"WebLogic prior to 10.3.6.0",
		"Oracle release version 12.1.0.2.0",
		"**Version:** 10.3.6.0",
		"<version>10.3.6.0</version>",
		`{"version": "10.3.6.0"}`,
		"The Tickera WordPress plugin before 3.5.2.5 does not",
		"in all versions up to, and including, 1.8.5.3 due",
		"Apache Struts versions 2.3.15.1 through 2.3.32.1 are vulnerable",
		"struts 2.3.15.1-RELEASE",
		"v10.3.6.0",
	})
	checkRedacted(t, map[string]string{
		"SNMP version 2c on 10.20.30.5":               "10.20.30",
		"host 10.3.6.0 before 10.3.6.1":               "10.3.6",
		"Oracle 11.2.0.4 on 10.20.30.40":              "10.20.30",
		"host 10.0.0.9 is up; nginx version 10.0.0.5": "10.0.0",
		"nginx version 10.0.0.5; host 10.0.0.9 is up": "10.0.0",
	})
}

// A version left readable is redacted on a later call once its network
// shows up as a real address, cached or not.
func TestIPv4_VersionRedactedOnceNetworkIsReal(t *testing.T) {
	e, _ := newCorpusEngine(t)
	const in = "WebLogic version 10.3.6.0"
	for i, want := range []bool{false, true} {
		if i == 1 {
			if _, err := e.Tokenize("scan of 10.3.6.7 done"); err != nil {
				t.Fatal(err)
			}
		}
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if redacted := out != in; redacted != want {
			t.Errorf("call %d: redacted=%v, want %v (%q)", i, redacted, want, out)
		}
	}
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

// Disabling allowlist.version_numbers (or the whole allowlist) redacts
// address-shaped versions again.
func TestIPv4_VersionToggle(t *testing.T) {
	const in = "Oracle Database version 11.2.0.4"
	for _, disabled := range []map[string]bool{
		{CategoryAllowlist + "." + SubcategoryVersionNumbers: true},
		{CategoryAllowlist: true},
	} {
		e, _ := newCorpusEngine(t)
		e.SetDetectors(FilterDetectors(DefaultCategorizedDetectors(), disabled))
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if out == in {
			t.Errorf("disabled %v: version left readable: %q", disabled, out)
		}
	}
	e, _ := newCorpusEngine(t)
	e.SetDetectors(FilterDetectors(DefaultCategorizedDetectors(), nil))
	if out, _ := e.Tokenize(in); out != in {
		t.Errorf("enabled: version redacted: %q", out)
	}
}

// Found by review: version cues must not cross a line or tab, a range
// end is not a version, "version"/"and older" after an address are not
// cues, and a long dotted run is an OID only under the ISO root.
func TestIPv4_VersionCueEdgesStillRedact(t *testing.T) {
	checkRedacted(t, map[string]string{
		"Host 10.20.30.40\nVersion 2.0.1 running":                                   "10.20.30",
		"ip: 10.20.30.40\nversion: 2.0.1":                                           "10.20.30",
		"Version\t10.20.30.40":                                                      "10.20.30",
		"Vulnerability scan of 10.20.30.1 through 10.20.31.254":                     "10.20.31",
		"vulnerable: 10.20.30.40 version 2.1 (apache)":                              "10.20.30",
		"scan 10.20.30.40 and older hosts":                                          "10.20.30",
		"tcpConnState.10.20.30.40.22.10.20.31.5.5555 = INTEGER: established(5)":     "10.20.30.40",
		"Hosts including 10.20.30.40 (Apache 2.4.49, CVE-2021-41773) need patching": "10.20.30",
		"Vulnerability scan covered hosts up to 10.20.31.7":                         "10.20.31",
		"Scan of 10.20.30.0/24 through 10.20.31.254 vulnerable hosts follow":        "10.20.31",
		"Patched 10.20.30.40 on 2026-12-01":                                         "10.20.30",
		"src<=10.20.30.40":                                                          "10.20.30",
	})
}

// Found by review: a dashed Aadhaar, and a code-object name on a common
// TLD, which is a real site.
func TestReview_DashedAadhaarAndCodeNameSites(t *testing.T) {
	checkRedacted(t, map[string]string{
		"Aadhaar 2406-2412-2506":     "2406",
		"https://location.com/login": "location.com",
		"see performance.com":        "performance.com",
	})
}

// Found by review (round 3): code and diffs compare addresses with
// "==" and "<", a table's "|" separates a Version column from an
// address, and "via"/"pivot" lead to hosts.
func TestIPv4_ComparisonsAndPivotsStillRedact(t *testing.T) {
	checkRedacted(t, map[string]string{
		"< 10.20.31.40\n< 10.20.31.41:443 open":          "10.20.31",
		"ip.addr == 10.20.32.47":                         "10.20.32",
		"if [ $IP == 10.20.30.50 ]":                      "10.20.30",
		"if ip <= 10.20.33.5:":                           "10.20.33",
		"Apache|Version|10.20.33.53":                     "10.20.33",
		"Plugin exploited via pivot through 10.20.30.43": "10.20.30",
	})
}
