package redact

import (
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func newCutEmailEngine(t *testing.T) *Engine {
	t.Helper()
	e, _ := newCorpusEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector([]*regexp.Regexp{
		regexp.MustCompile(`(?i)acmecorp`),
	})))
	return e
}

// An address cut before its TLD, as SQL injection output prints it, is
// not an email to the email detector; only the block rule fires on the
// domain. The name in front of the "@" must not go out as written.
func TestCutEmail_NameBeforeBlockedDomainIsReplaced(t *testing.T) {
	e := newCutEmailEngine(t)
	in := "row 3: jane.roe@acmecorp-fix\nrow 4: Ops.Lead@AcmeCorp-fixtu"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"jane.roe", "ops.lead", "Ops.Lead", "acmecorp", "AcmeCorp"} {
		if strings.Contains(out, leak) {
			t.Fatalf("%q leaked: %q", leak, out)
		}
	}
	if !strings.Contains(out, "-fix\n") || !strings.HasSuffix(out, "-fixtu") {
		t.Fatalf("text after the replaced part should stay as written: %q", out)
	}
	// Names come back lowercased, as the email detector already restores them.
	want := "row 3: jane.roe@acmecorp-fix\nrow 4: ops.lead@AcmeCorp-fixtu"
	if back := e.Detokenize(out); back != want {
		t.Fatalf("round trip:\n  out:  %q\n  back: %q\n  want: %q", out, back, want)
	}
}

// The same text sent again (history is resent every turn) must give the
// same output, and output fed back in must not be replaced twice.
func TestCutEmail_StableAndIdempotent(t *testing.T) {
	e := newCutEmailEngine(t)
	in := "dump: jane.roe@acmecorp-fix and admin@acmecorp-fixture.com"
	out1, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if out1 != out2 {
		t.Fatalf("not stable:\n  %q\n  %q", out1, out2)
	}
	again, err := e.Tokenize(out1)
	if err != nil {
		t.Fatal(err)
	}
	if again != out1 {
		t.Fatalf("output was changed when sent back in:\n  %q\n  %q", out1, again)
	}
}

// "x@y" text where nothing after the "@" was flagged stays as it is.
func TestCutEmail_LeavesUnflaggedTextAlone(t *testing.T) {
	e := newCutEmailEngine(t)
	for _, in := range []string{
		"jane.roe@othercorp-fix",
		"pip install pkg@1.2.3",
		"@Override public void run()",
		"see git@github.com:org/repo.git",
		"node@20 and lodash@4.17.21",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if out != in {
			t.Errorf("changed %q to %q", in, out)
		}
	}
}

// TestCutEmailLocalPass_GateCoversBothTokenKinds: the pass is skipped
// unless the text has "@" + the domain token prefix, which must also
// start a block token.
func TestCutEmailLocalPass_GateCoversBothTokenKinds(t *testing.T) {
	if !strings.HasPrefix(tokenstore.TokenCustomBlockPrefix, tokenstore.TokenDomainPrefix) {
		t.Fatalf("block tokens no longer start with %q; cutEmailLocalPass's check misses them", tokenstore.TokenDomainPrefix)
	}
}
