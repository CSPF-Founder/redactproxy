package redact

import (
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestEngine_SetDetectors_TakesEffectForSubsequentCalls(t *testing.T) {
	e, _ := newCorpusEngine(t)

	// Starts with the full default set: domain gets caught.
	out, err := e.Tokenize("visit widgetcorp-fixture.com")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "widgetcorp-fixture.com") {
		t.Fatalf("domain should be redacted before SetDetectors: %q", out)
	}

	// Swap to an empty detector set: nothing should be caught anymore.
	e.SetDetectors(nil)
	out2, err := e.Tokenize("visit widgetcorp-fixture.com again")
	if err != nil {
		t.Fatal(err)
	}
	if out2 != "visit widgetcorp-fixture.com again" {
		t.Fatalf("expected no redaction with an empty detector set, got %q", out2)
	}
}

func TestEngine_SetAllowPatterns_TakesEffectForSubsequentCalls(t *testing.T) {
	e, _ := newCorpusEngine(t)

	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`^mylab-fixture\.io$`)})

	out, err := e.Tokenize("target widgetcorp-fixture.com, our lab mylab-fixture.io")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "mylab-fixture.io") {
		t.Errorf("allow-listed domain should stay literal, got %q", out)
	}
	if strings.Contains(out, "widgetcorp-fixture.com") {
		t.Errorf("non-allow-listed domain leaked: %q", out)
	}

	// Clearing the allow-list re-enables redaction for it.
	e.SetAllowPatterns(nil)
	out2, err := e.Tokenize("our lab mylab-fixture.io")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out2, "mylab-fixture.io") {
		t.Errorf("expected redaction to resume after clearing the allow-list, got %q", out2)
	}
}

// TestEngine_AllowList_EmailWholeDetectionDropped confirms the
// documented whole-detection semantics: allow-listing a domain that's
// also part of an email address leaves the WHOLE email untouched (local
// part included), not just the domain portion. See SetAllowPatterns's
// doc comment for why (a Format function assumes every one of its
// Lookups resolved to a real token; partially resolving one and not the
// other isn't representable).
func TestEngine_AllowList_EmailWholeDetectionDropped(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`^mylab-fixture\.io$`)})

	out, err := e.Tokenize("contact admin@mylab-fixture.io for access")
	if err != nil {
		t.Fatal(err)
	}
	if out != "contact admin@mylab-fixture.io for access" {
		t.Fatalf("expected the whole email untouched when its domain is allow-listed, got %q", out)
	}
}

// TestEngine_ConcurrentReloadDuringTokenize stress-tests the atomic-
// pointer swap under -race: many goroutines calling Tokenize while
// SetDetectors/SetAllowPatterns are called concurrently from another
// goroutine, simulating the real proxy's request-serving goroutines
// running alongside its background rules-file watcher.
func TestEngine_ConcurrentReloadDuringTokenize(t *testing.T) {
	e, _ := newCorpusEngine(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := e.Tokenize("visit widgetcorp-fixture.com and 10.0.0.5"); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}

	for i := 0; i < 50; i++ {
		e.SetDetectors(DefaultDetectors())
		e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`^somelab-fixture\.io$`)})
	}
	close(stop)
	wg.Wait()
}

// TestEngine_AllowList_HostEntryCoversThatHostOnly: an allow entry for a
// single host leaves that host (and an email at it) literal, while a
// sibling host under the same domain, and the bare domain, stay
// redacted. Before, a domain detection was checked only by its
// registrable domain, so a host entry matched nothing. The sibling is
// minted first so the domain is already a known value in the store.
func TestEngine_AllowList_HostEntryCoversThatHostOnly(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^box2\.otherlab-fixture\.io$`)})

	if out, err := e.Tokenize("ssh box3.otherlab-fixture.io now"); err != nil {
		t.Fatal(err)
	} else if strings.Contains(out, "otherlab-fixture.io") {
		t.Fatalf("sibling host should be redacted, got %q", out)
	}
	for _, in := range []string{
		"ssh box2.otherlab-fixture.io now",
		"ssh BOX2.otherlab-fixture.io now",
		"mail ops@box2.otherlab-fixture.io now",
		"open https://box2.otherlab-fixture.io/login now",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if out != in {
			t.Errorf("allowed host should stay literal: %q -> %q", in, out)
		}
	}
	for _, in := range []string{"ssh box3.otherlab-fixture.io now", "see otherlab-fixture.io now"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "otherlab-fixture.io") {
			t.Errorf("only the allowed host should pass: %q -> %q", in, out)
		}
	}
}

// TestEngine_AllowList_DomainEntryCoversSubdomains pins the documented
// meaning of an allow entry on a domain: the domain and every host
// under it.
func TestEngine_AllowList_DomainEntryCoversSubdomains(t *testing.T) {
	e, _ := newCorpusEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^mylab-fixture\.io$`)})
	for _, in := range []string{"ssh mylab-fixture.io now", "ssh a.b.mylab-fixture.io now"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if out != in {
			t.Errorf("domain entry should cover %q, got %q", in, out)
		}
	}
}

// TestEngine_AllowList_RegexEntryDoesNotMatchWholeHost: only a literal
// allow entry is compared with a detection's whole host. A regex entry
// written for something else ("^dev", "box2") must not exempt a client
// host that happens to contain it; that would send the client's domain
// out next to its own token.
func TestEngine_AllowList_RegexEntryDoesNotMatchWholeHost(t *testing.T) {
	for _, pat := range []string{`^dev`, `box2`, `(?i)^dev\..*$`} {
		e, _ := newCorpusEngine(t)
		e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(pat)})
		for _, in := range []string{
			"see dev.clientsecret-fixture.com now",
			"mail jane@dev.clientsecret-fixture.com now",
			"ssh box2.clientsecret-fixture.com now",
		} {
			out, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "clientsecret-fixture") {
				t.Errorf("regex allow %q exempted a client host: %q -> %q", pat, in, out)
			}
		}
	}
}

func TestLiteralAllowValue(t *testing.T) {
	cases := []struct {
		src  string
		want string
		ok   bool
	}{
		{`(?i)^box2\.mylab\.internal$`, "box2.mylab.internal", true},
		{`(?i)^` + regexp.QuoteMeta(`a+b(c)*.x`) + `$`, "a+b(c)*.x", true},
		{`(?i)^dev.*$`, "", false},
		{`^dev`, "", false},
		{`(?i)^(.*\.)?github\.com$`, "", false},
		{`(?i)^$`, "", false},
		{`(?i)^box2\.x$extra`, "", false},
	}
	for _, c := range cases {
		got, ok := literalAllowValue(c.src)
		if got != c.want || ok != c.ok {
			t.Errorf("literalAllowValue(%q) = %q, %v; want %q, %v", c.src, got, ok, c.want, c.ok)
		}
	}
}
