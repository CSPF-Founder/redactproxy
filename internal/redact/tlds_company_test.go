package redact

import (
	"strings"
	"testing"
)

func TestDomain_CompanyAndCityEndings(t *testing.T) {
	for _, tld := range []string{"bank", "insurance", "pharmacy", "llc", "creditunion", "dubai", "swiss"} {
		for _, in := range []string{"https://acmecorpfix." + tld + "/x", "mail bob@acmecorpfix." + tld, "visit www.acmecorpfix." + tld} {
			e, _ := newTestEngine(t)
			out, err := e.Tokenize(in)
			if err != nil || strings.Contains(out, "acmecorpfix") {
				t.Errorf("%q sent as %q, %v", in, out, err)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q restored as %q", in, back)
			}
		}
	}
}
