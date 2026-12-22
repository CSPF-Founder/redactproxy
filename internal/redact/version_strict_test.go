package redact

import (
	"regexp"
	"strings"
	"testing"
)

func TestIPv4_VersionWordingAboutHosts(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"scan and later", "scan 10.21.30.40 and later 10.22.30.41", []string{"10.21.30", "10.22.30"}, nil},
		{"going live", "upgrade prior to 10.23.30.40 going live", []string{"10.23.30"}, nil},
		{"no software named", "prior to 10.3.6.0", []string{"10.3.6"}, nil},
		{"public", "Version: 54.210.11.12", []string{"54.210.11"}, nil},
		{"public, after a product", "WebLogic prior to 54.210.11.12", []string{"54.210.11"}, nil},
	})
	runLeakCases(t, same("Version: 10.3.6.0", "Oracle Database version 11.2.0.4", "WebLogic <= 12.2.1.3", "WebLogic prior to 10.3.6.0",
		"Struts 2.3.15.1 and earlier", `{"version": "12.2.1.3"}`, "Fixed in version 2.3.15.1", "version 192.168.1.5",
		"**Fixed in Mistune 3.3.4.** Upgrade"))
}

// A block rule wins over the version exception, so an operator can name
// the client's public ranges.
func TestIPv4_BlockRuleBeatsVersionException(t *testing.T) {
	e, _ := newTestEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{regexp.MustCompile(`\b23\.45\.\d+\.\d+\b`)})))
	out, err := e.Tokenize("Version: 23.45.6.7")
	if err != nil || strings.Contains(out, "23.45") {
		t.Errorf("got %q, %v", out, err)
	}
}
