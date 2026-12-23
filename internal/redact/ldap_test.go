package redact

import (
	"regexp"
	"strings"
	"testing"
)

func TestLDAPNames(t *testing.T) {
	gone := []string{"acmebank", "ACMEBANK"}
	runLeakCases(t, []leakCase{
		{"user", "CN=bob,OU=IT,DC=corp,DC=acmebank,DC=com", gone, []string{"CN=bob,OU=IT,DC=corp,DC=tok", ",DC=com"}},
		{"two parts", "DC=acmebank,DC=com", gone, []string{"DC=tok", ",DC=com"}},
		{"lower case", "ldapsearch -b 'dc=acmebank,dc=com' x", gone, []string{"-b 'dc=tok", ",dc=com' x"}},
		{"capitals", "DC=CORP,DC=ACMEBANK,DC=COM", gone, []string{"DC=CORP,DC=TOK", ",DC=COM"}},
		{"spaces", "DC=corp, DC=acmebank, DC=com", gone, []string{"DC=corp, DC=tok", ", DC=com"}},
		{"escaped commas", `DC=corp\,DC=acmebank\,DC=com`, gone, []string{`DC=corp\,DC=tok`}},
		{"URL", "ldap://h/CN%3Dbob%2CDC%3Dacmebank%2CDC%3Dcom", gone, []string{"%2CDC%3Dcom"}},
		{"two-part ending", "DC=ad,DC=acmebank,DC=co,DC=uk", gone, []string{"DC=ad,DC=tok", ",DC=co,DC=uk"}},
		{"internal endings", "DC=acmebank,DC=local DC=acmebank,DC=corp dc=acmebank,dc=lan", gone, nil},
		{"zones", "DC=ForestDnsZones,DC=acmebank,DC=com", gone, []string{"DC=ForestDnsZones,DC=tok"}},
		{"in JSON", `{"distinguishedname":"CN=DC01,OU=Domain Controllers,DC=acmebank,DC=com","x":1}`, gone, []string{`OU=Domain Controllers,DC=tok`, `","x":1}`}},
		{"in JSON, line break", `"a\nDC=acmebank,DC=com\nb"`, gone, []string{`\nb"`}},
		{"two names", "DC=acmebank,DC=com;DC=acmebank,DC=org", gone, nil},
		{"the name in a label", "DC=acmebank-dc,DC=acmebank,DC=com", gone, nil},
		{"next to the host", "dc01.acmebank.com CN=x,DC=acmebank,DC=com", gone, nil},
	})
	runLeakCases(t, same("dc=example,dc=com", "DC=foo", "abcDC=acmebank,DC=com", "DC=x, y", "dc = 5, dc = 6", "DC=1,DC=2", "AC=1,DC=com", "dc=a,cn=b"))

	// One domain, one placeholder.
	e, _ := newTestEngine(t)
	host, err := e.Tokenize("acmebank.com")
	if err != nil {
		t.Fatal(err)
	}
	label := strings.TrimSuffix(host, ".com")
	if out, _ := e.Tokenize("DC=acmebank,DC=com"); out != "DC="+label+",DC=com" {
		t.Errorf("host %q, LDAP name %q", host, out)
	}
	// Names the model writes, in full, in part or beside a host.
	for in, want := range map[string]string{
		"DC=" + label + ",DC=com":                                "DC=acmebank,DC=com",
		"OU=x,DC=" + label:                                       "OU=x,DC=acmebank",
		"DC=" + strings.ToUpper(label) + ",DC=COM":               "DC=ACMEBANK,DC=COM",
		"-d " + host + " -b DC=" + label + ",DC=com":             "-d acmebank.com -b DC=acmebank,DC=com",
		"xDC=" + host:                                            "xDC=acmebank.com",
		"DC=" + strings.Repeat("tok0123456789abcdef", 1) + ",DC": "DC=tok0123456789abcdef,DC",
	} {
		if got := e.Detokenize(in); got != want {
			t.Errorf("%q restored to %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"DC=acmebank,DC=com", "cn=x,dc=acmebank,dc=corp"} {
		if found, err := e.Find(in); err != nil || len(found) != 1 || !strings.Contains(found[0].Value, "acmebank") {
			t.Errorf("Find(%q) = %v, %v", in, found, err)
		}
	}
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^acmebank\.com$`)})
	if out, _ := e.Tokenize("DC=acmebank,DC=com"); out != "DC=acmebank,DC=com" {
		t.Errorf("allowed: %q", out)
	}
	blocked, _ := newTestEngine(t)
	blocked.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)acmebank")})))
	runIn := "CN=x,DC=acmebank,DC=com"
	out, err := blocked.Tokenize(runIn)
	if err != nil || strings.Contains(out, "acmebank") || blocked.Detokenize(out) != runIn {
		t.Errorf("blocked name: %q, %v", out, err)
	}
}
