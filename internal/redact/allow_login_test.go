package redact

import (
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// The built-in allow list is about hosts. It never lets a login through.
func TestLinkLogin_WellKnownHosts(t *testing.T) {
	e, _ := newTestEngine(t)
	for text, keep := range map[string]string{
		"https://svc:Winter2025x@outlook.office365.com/EWS/Exchange.asmx": "@outlook.office365.com/EWS/Exchange.asmx",
		"curl https://svc:Winter2025x@api.github.com/user":                "@api.github.com/user",
		"password=Winter2025x.github.com":                                 "password=" + tokenstore.TokenPasswordPrefix,
		"git clone git@github.com:acme/tool.git":                          "git@github.com:acme/tool.git",
		"ssh://git@github.com/acme/tool.git":                              "ssh://git@github.com/acme/tool.git",
	} {
		if out := hidden(t, e, text); strings.Contains(out, "Winter2025x") || !strings.Contains(out, keep) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	// What the user allows stays readable, whatever it was taken for.
	allowed, _ := newTestEngine(t)
	allowed.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^Winter2025x$`)})
	if out := hidden(t, allowed, "password=Winter2025x"); out != "password=Winter2025x" {
		t.Errorf("an allowed value was replaced: %q", out)
	}
}
