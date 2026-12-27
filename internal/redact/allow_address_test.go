package redact

import (
	"regexp"
	"strings"
	"testing"
)

// allowing returns an engine with one allow entry, compiled as rules.json's.
func allowing(t *testing.T, value string, isRegex bool) *Engine {
	t.Helper()
	if !isRegex {
		value = "(?i)^" + regexp.QuoteMeta(value) + "$"
	}
	e, _ := newTestEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(value)})
	return e
}

func TestAllow_Addresses(t *testing.T) {
	for _, tt := range []struct {
		value    string
		regex    bool
		readable string
		hidden   string
	}{
		{"10.20.4.10", false, "10.20.4.10", "10.20.4.11 10.20.4.1 10.20.4.100 110.20.4.10"},
		{"10.20.4.10", false, "http://10.20.4.10:8080/ ip-10-20-4-10.", "10.20.5.10"},
		{"10.20.4.0/24", false, "10.20.4.10 10.20.4.255 10.20.4.0/24", "10.20.5.1 10.20.40.1"},
		{"10.20.4.0/23", false, "10.20.4.10 10.20.5.9", "10.20.6.1"},
		{"10.20.4", false, "10.20.4.10 10.20.4.11", "10.20.5.1"},
		{`^10\.20\.4\.1\d$`, true, "10.20.4.10 10.20.4.19", "10.20.4.20 10.20.4.1"},
		{`10\.20\.4\.\d+`, true, "10.20.4.10 10.20.4.20", "10.20.5.1"},
		{"2001:470:1f0b:16ec::15", false, "2001:470:1f0b:16ec::15 2001:470:1F0B:16EC:0::15", "2001:470:1f0b:16ec::16"},
		{"2001:470:1f0b:16ec::/64", false, "2001:470:1f0b:16ec::15", "2001:470:1f0b:16ed::15"},
		{"+91 98455 41234", false, "+91 98455 41234 +919845541234 +91-98455-41234", "+91 98455 41235"},
		{`^\+91 98455`, true, "+91 98455 41234", "+91 98456 41234"},
		{"(415) 732-2671", false, "415-732-2671 (415) 732-2671", "415-732-2672"},
	} {
		e := allowing(t, tt.value, tt.regex)
		if out := hidden(t, e, tt.readable); out != tt.readable {
			t.Errorf("%s: %q was sent as %q", tt.value, tt.readable, out)
		}
		for v := range strings.SplitSeq(tt.hidden, " ") {
			if strings.HasPrefix(tt.hidden, "+91 ") {
				v = tt.hidden
			}
			if out := hidden(t, e, "at "+v+" now"); strings.Contains(out, v) {
				t.Errorf("%s: %q was sent as it is", tt.value, v)
			}
		}
	}
}

// An allowed address lets nothing else through.
func TestAllow_AddressKeepsThePasswordHidden(t *testing.T) {
	for _, value := range []string{"10.20.4.10", "10.20.4.0/24", "10.20.4"} {
		e := allowing(t, value, false)
		out := hidden(t, e, "https://bob:Winter2025x@10.20.4.10/ 10.20.4.10.acmebank.com")
		if strings.Contains(out, "Winter2025x") || strings.Contains(out, "acmebank") || strings.Count(out, "10.20.4.10") != 2 {
			t.Errorf("%s: %q", value, out)
		}
	}
	e := allowing(t, `10\.20\.4`, true)
	if out := hidden(t, e, "https://bob:Winter2025x@10.20.4.10/ mysql://a:Pw7x@10.20.4.10/x"); strings.Contains(out, "Winter2025x") || strings.Contains(out, "Pw7x") {
		t.Errorf("%q", out)
	}
}
