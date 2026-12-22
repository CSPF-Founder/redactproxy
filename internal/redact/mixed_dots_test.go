package redact

import "testing"

func TestMixedEscapedDots(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"address", `grep '10\.77.30\.40' x`, []string{"77", "10\\."}, []string{"grep '", "' x"}},
		{"address, one escaped", `10.77.30\.40`, []string{"77"}, nil},
		{"address, escaped twice", `10\\.77\.30.40`, []string{"77"}, nil},
		{"domain", `portal\.acmecorp-fixture.com`, []string{"acmecorp"}, nil},
		{"domain, last dot", `portal.acmecorp-fixture\.com`, []string{"acmecorp"}, nil},
		{"two-part ending", `portal\.acmecorp-fixture.co\.uk`, []string{"acmecorp"}, nil},
		{"after an underscore", `nmap_10\.1\.2\.3\.xml`, []string{`10\.1`}, []string{"nmap_", `\.xml`}},
	})
	runLeakCases(t, same(`foo\.qux.zzz`, `C:\a.b\.config`, `os\.path.join(a)`, `\.py`, `1\.2`))
}
