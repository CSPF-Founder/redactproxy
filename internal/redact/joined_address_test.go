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
