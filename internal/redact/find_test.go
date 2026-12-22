package redact

import (
	"strings"
	"testing"
)

// Find must report something exactly when Tokenize would change the text:
// what it misses is sent.
func TestFind_AgreesWithTokenize(t *testing.T) {
	for _, in := range []string{
		`portal\.acmecorp-fixture\.com`, `10\.20\.30\.41`, `10\\.20\\.30\\.41`, `10\.77.30\.40`, `portal\.acmecorp-fixture.com`,
		"portal.acmecorp-fixture.com", "10.20.30.41", "nmap_10.20.30.41.xml", "password: Winter#2024x", "+14152670137",
		`{"a":"x\n10.20.30.41"}`, "bob@acmecorp-fixture.com",
		"nothing here", `C:\Users\.config`, `^foo\.bar$`, `os\.path.join`, "https://opencode.ai/docs", "https://models.dev/api.json", "AGENTS.md/skill", "see github.com",
	} {
		e, _ := newTestEngine(t)
		found, err := e.Find(in)
		if err != nil {
			t.Fatal(err)
		}
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if (len(found) > 0) != (out != in) {
			t.Errorf("%q: Find %v, Tokenize %q", in, found, out)
		}
		for _, f := range found {
			if !strings.Contains(in, f.Value) {
				t.Errorf("%q: value %q is not as written", in, f.Value)
			}
		}
	}
}
