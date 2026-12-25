package redact

import (
	"strings"
	"testing"
)

// nmap writes "0." after the domain it reads from an LDAP server.
func TestNmapLDAPDomain(t *testing.T) {
	line := "389/tcp open ldap Microsoft Windows Active Directory LDAP (Domain: fjordline.local0., Site: Default-First-Site-Name)"
	runLeakCases(t, []leakCase{
		{"as printed", line, []string{"fjordline"}, []string{".local0., Site: Default"}},
		{"subdomain", strings.Replace(line, "fjordline.local", "corp.fjordline.co.uk", 1), []string{"fjordline"}, []string{"corp.tok"}},
		{"in XML", `<service extrainfo="Domain: fjordline.net0., Site: X" />`, []string{"fjordline"}, nil},
	})
	e, _ := newTestEngineWithDetectors(t, FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(map[string]bool{"fjordline.home": true}), nil))
	if out, err := e.Tokenize(strings.Replace(line, "local0", "home0", 1)); err != nil || strings.Contains(out, "fjordline") {
		t.Errorf("a --domain value is left: %s, %v", out, err)
	}
	runLeakCases(t, same("Domain: 10., x", "see fig.com0. or not", "v1.app0.1"))
}
func TestIPv6JoinedToOther(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"line number", "src/hosts.txt:7:2a03:2880:f12f:83::15 web01", []string{"2a03", "f12f"}, []string{"hosts.txt:7:fd00:c0de:", "::15 web01"}},
		{"line and column", "src/hosts.txt:7:12:2a03:2880:f12f:83::15 web01", []string{"2a03"}, []string{"hosts.txt:7:12:fd00"}},
		{"port", "tcp6 0 0 2a03:2880:f12f:83:face:b00c:1:25de:443 :::* LISTEN", []string{"2a03", "f12f"}, []string{":face:b00c:1:25de:443 :::*"}},
		{"label", "addr:2001:db9:1:2::15", []string{"db9"}, []string{"addr:fd00:c0de:"}},
		{"label of hex letters", "bad:2a03:2880:f12f:83::15", []string{"2a03"}, []string{"bad:fd00"}},
		{"both", "a.txt:3:2a03:2880:f12f:83:face:b00c:1:25de:8080 x", []string{"2a03"}, []string{"a.txt:3:fd00", ":8080 x"}},
		{"unique local", "x:9:fd12:3456:789a:1::5", []string{"3456"}, nil},
	})
	e, _ := newTestEngine(t)
	if out, _ := e.Tokenize("abcd:2345::5"); strings.Contains(out, "abcd") {
		t.Errorf("a part of the address is left: %q", out)
	}
	runLeakCases(t, same("12:30:45:123456", "a:1:2:3:4", "file.go:12:5: x", "std::vec::Vec", "::1", "sha256:12:34:56", "1:2:3:4:5:6:7:8:9"))
}
