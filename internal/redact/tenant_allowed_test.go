package redact

import (
	"regexp"
	"strings"
	"testing"
)

func allowed(values ...string) (out []*regexp.Regexp) {
	for _, v := range values {
		out = append(out, regexp.MustCompile("(?i)^"+regexp.QuoteMeta(v)+"$"))
	}
	return out
}

// Allowing the client's domain, or the name, also frees the name in its
// address at a provider, whether the rule or the link came first.
func TestTenantName_Allowed(t *testing.T) {
	const link = "acmebank.com https://acmebank.sharepoint.com/x"
	for _, c := range []struct {
		allow []string
		seen  string
		text  string
		stays []string // readable parts of text
		gone  bool     // the name is in none of the rest
	}{
		{[]string{"acmebank.com"}, link, "acmebank.com www.acmebank.com", []string{"acmebank.com www.acmebank.com"}, false},
		{[]string{"acmebank.com"}, link, "acmebank and /opt/acmebank/x", []string{"acmebank and /opt/acmebank/x"}, false},
		{[]string{"acmebank.com"}, link, "https://acmebank.sharepoint.com/y", []string{"acmebank."}, false},
		{[]string{"acmebank.com"}, link, "jane.roe@acmebank.com", []string{"@acmebank.com"}, false},
		{[]string{"acmebank.com"}, "bob@acmebank.net https://acmebank.sharepoint.com/x", "acmebank.com and acmebank", []string{"acmebank.com and acmebank"}, false},
		{[]string{"acmebank"}, link, "https://acmebank.sharepoint.com/y and acmebank", []string{"acmebank.", " acmebank"}, false},
		{[]string{"vpn.acmebank.com"}, link, "vpn.acmebank.com and acmebank and www.acmebank.com", []string{"vpn.acmebank.com and "}, true},
		{[]string{"other.com"}, link, "acmebank and https://acmebank.sharepoint.com/y", nil, true},
	} {
		for _, linkFirst := range []bool{true, false} {
			e, _ := newTestEngine(t)
			if linkFirst {
				_, _ = e.Tokenize(c.seen)
				e.SetAllowPatterns(allowed(c.allow...))
			} else {
				e.SetAllowPatterns(allowed(c.allow...))
				_, _ = e.Tokenize(c.seen)
			}
			sent, err := e.Tokenize(c.text)
			if err != nil || e.Detokenize(sent) != c.text {
				t.Errorf("allow %v, link first %v: %q was sent as %q, back as %q, error %v", c.allow, linkFirst, c.text, sent, e.Detokenize(sent), err)
			}
			rest := sent
			for _, s := range c.stays {
				if !strings.Contains(sent, s) {
					t.Errorf("allow %v, link first %v: %q was sent as %q", c.allow, linkFirst, c.text, sent)
				}
				rest = strings.ReplaceAll(rest, s, "")
			}
			if c.gone && strings.Contains(rest, "acmebank") {
				t.Errorf("allow %v, link first %v: %q was sent as %q", c.allow, linkFirst, c.text, sent)
			}
		}
	}
	// A block entry wins, as without the link.
	for _, seen := range []string{"", link} {
		for _, ruleFirst := range []bool{true, false} {
			e, _ := newTestEngine(t)
			rules := func() {
				e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`(?i)acmebank`)})))
				e.SetAllowPatterns(allowed("acmebank.com"))
			}
			if ruleFirst {
				rules()
			}
			_, _ = e.Tokenize(seen)
			if !ruleFirst {
				rules()
			}
			in := "acmebank and https://acmebank.sharepoint.com/y and acmebank.com"
			if sent, _ := e.Tokenize(in); strings.Contains(sent, "acmebank") || e.Detokenize(sent) != in {
				t.Errorf("with a block entry, after %q: %q was sent as %q", seen, in, sent)
			}
		}
	}
}
