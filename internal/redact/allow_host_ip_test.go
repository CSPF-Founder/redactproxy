package redact

import (
	"regexp"
	"strings"
	"testing"
)

// An allow entry for one of the two values in a host leaves the other
// one to be replaced.
func TestAllow_HostWithAddressDecidedPerValue(t *testing.T) {
	const network, domain = `(?i)^10\.20\.30$`, `(?i)^acmecorp-fixture\.com$`
	cases := []struct {
		name, allow, in string
		gone, kept      []string
	}{
		{"network, dashed", network, "https://10-20-30-40.acmecorp-fixture.com/x", []string{"acmecorp"}, []string{"10-20-30-40"}},
		{"network, dotted", network, "https://10.20.30.40.acmecorp-fixture.com/x", []string{"acmecorp"}, []string{"10.20.30.40"}},
		{"network, email", network, "bob@10-20-30-40.acmecorp-fixture.com", []string{"acmecorp", "bob"}, []string{"10-20-30-40"}},
		{"domain, dashed", domain, "https://10-20-30-40.acmecorp-fixture.com/x", []string{"10-20-30"}, []string{"acmecorp-fixture.com"}},
		{"domain, dotted", domain, "https://10.20.30.40.acmecorp-fixture.com/x", []string{"10.20.30"}, []string{"acmecorp-fixture.com"}},
		{"domain, email", domain, "bob@10-20-30-40.acmecorp-fixture.com", []string{"10-20-30"}, []string{"bob@", "acmecorp-fixture.com"}},
		{"both", network + "|" + domain, "https://10-20-30-40.acmecorp-fixture.com/x", nil, []string{"10-20-30-40.acmecorp-fixture.com"}},
		{"that host", "(?i)^" + regexp.QuoteMeta("10-20-30-40.acmecorp-fixture.com") + "$", "https://10-20-30-40.acmecorp-fixture.com/x", nil, []string{"10-20-30-40.acmecorp-fixture.com"}},
		{"neither", `^other$`, "https://10-20-30-40.acmecorp-fixture.com/x", []string{"acmecorp", "10-20-30"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newTestEngine(t)
			var allow []*regexp.Regexp
			for _, p := range strings.Split(c.allow, "|") {
				allow = append(allow, regexp.MustCompile(p))
			}
			e.SetAllowPatterns(allow)
			out, err := e.Tokenize(c.in)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range c.gone {
				if strings.Contains(out, g) {
					t.Errorf("%q still in %q", g, out)
				}
			}
			for _, k := range c.kept {
				if !strings.Contains(out, k) {
					t.Errorf("%q missing from %q", k, out)
				}
			}
			if back := e.Detokenize(out); back != c.in {
				t.Errorf("restored %q, want %q", back, c.in)
			}
		})
	}
}
