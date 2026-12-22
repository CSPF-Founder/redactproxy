package redact

import (
	"strings"
	"testing"
)

func TestEmailWithEscapedDots(t *testing.T) {
	gone := []string{"jane", "roe", "acmecorp"}
	runLeakCases(t, []leakCase{
		{"all escaped", `grep 'jane\.roe@acmecorp-fixture\.com' x`, gone, []string{"grep '", "' x"}},
		{"name only", `jane\.roe@acmecorp-fixture.com`, gone, nil},
		{"domain only", `jane.roe@acmecorp-fixture\.com`, gone, nil},
		{"escaped twice", `jane\\.roe@acmecorp-fixture\\.com`, gone, nil},
		{"three parts and a plus", `jane\.m\.roe\+x@acmecorp-fixture\.com`, gone, nil},
		{"mixed", `jane\.m.roe@acmecorp-fixture.com`, gone, nil},
		{"after a line break", `to\njane\.roe@acmecorp-fixture.com`, gone, nil},
		{"path before", `C:\Users\jane.roe@acmecorp-fixture.com`, []string{"roe", "acmecorp"}, []string{`C:\Users\`}},
	})
	e, _ := newTestEngine(t)
	for _, in := range []string{`jane\.roe@acmecorp-fixture\.com`, `jane\.roe@acmecorp-fixture.com`} {
		found, err := e.Find(in)
		if err != nil || len(found) == 0 {
			t.Errorf("Find(%q) = %v, %v", in, found, err)
		}
		all := ""
		for _, f := range found {
			all += f.Value
		}
		if !strings.Contains(all, `jane\.roe`) {
			t.Errorf("Find(%q) = %v, without the name", in, found)
		}
	}
}
