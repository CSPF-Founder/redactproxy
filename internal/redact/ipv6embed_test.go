package redact

import (
	"regexp"
	"strings"
	"testing"
)

// TestEngine_IPv4InsideIPv6IsRedacted: the IPv6 candidate stopped at the
// first dot, so the IPv6 detection took "::ffff:10" and the rest of the
// IPv4 address went out as it was.
func TestEngine_IPv4InsideIPv6IsRedacted(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, in := range []string{
		"peer ::ffff:10.1.2.3 connected",
		"nat64 64:ff9b::10.1.2.3",
		"ula fd12:3456:789a:1::10.1.2.3 up",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "10.1.2.3") || strings.Contains(out, "1.2.3") || strings.Contains(out, "fd12") {
			t.Errorf("LEAK: %q -> %q", in, out)
			continue
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
	}
}

// TestEngine_DetokenizeSuffixOnLabelBoundary: a placeholder followed by a
// longer suffix ("tok….company") consumed ".com" and restored
// "acmecorp.company", a different domain.
func TestEngine_DetokenizeSuffixOnLabelBoundary(t *testing.T) {
	e, _ := newCorpusEngine(t)
	out, err := e.Tokenize("host portal.acmecorp-fixture.com")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimSuffix(strings.TrimPrefix(out, "host portal."), ".com")
	for in, want := range map[string]string{
		tok + ".com":          "acmecorp-fixture.com",
		tok + ".com.":         "acmecorp-fixture.com.",
		tok + ".com/x":        "acmecorp-fixture.com/x",
		tok + ".company":      "acmecorp-fixture.com.company",
		"www." + tok + ".com": "www.acmecorp-fixture.com",
	} {
		if got := e.Detokenize(in); got != want {
			t.Errorf("Detokenize(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEngine_BlockNameAcrossSpacingAndInvisibleChars: a block entry
// matched only its exact characters, so two spaces, a line wrap, or a
// zero-width space or soft hyphen copied from a web page let it through.
func TestEngine_BlockNameAcrossSpacingAndInvisibleChars(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{
		regexp.MustCompile(`(?i)Müller\s+Logistik`),
		regexp.MustCompile(`(?i)Zorblax`),
	})))
	for _, in := range []string{
		"Müller  Logistik",
		"Müller\nLogistik",
		"for Zor\u200bblax today",
		"for Zor\u00adblax today",
		"\ufeffZorblax",
		"Zorblax and Zor\u200dblax",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "Logistik") || strings.Contains(out, "blax") {
			t.Errorf("LEAK: %q -> %q", in, out)
			continue
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
	}
}

// TestEngine_IPv4InHostLabelIsRedacted: an address in a subdomain label
// went out with the host, since the domain detection covering the whole
// host won the overlap and kept its labels as written.
func TestEngine_IPv4InHostLabelIsRedacted(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, in := range []string{
		"ssh ip-10-20-30-40.ec2.internal",
		"curl https://10-20-30-40.acmecorp-fixture.com/x",
		"open grafana.10.20.30.40.nip.io now",
		"node IP-10-20-30-41.EC2.INTERNAL ready",
		"plain 10.20.30.42 stays as before",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "20-30") || strings.Contains(out, "20.30") {
			t.Errorf("LEAK: %q -> %q", in, out)
			continue
		}
		if back := e.Detokenize(out); !strings.EqualFold(back, in) {
			t.Errorf("round trip: %q -> %q -> %q", in, out, back)
		}
		t.Logf("%q -> %q", in, out)
	}
	// A version-like or out-of-range label is left alone.
	for _, in := range []string{"v1-2-3-400.example-fixture.com", "build-2026-12-13.acmecorp-fixture.com"} {
		out, _ := e.Tokenize(in)
		if !strings.Contains(out, strings.Split(in, ".")[0]) {
			t.Errorf("%q: label changed: %q", in, out)
		}
	}
}
