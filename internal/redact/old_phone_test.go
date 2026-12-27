package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Up to v1.0.0 a number was stored as it was written, with its "+1".
func TestUSPhone_OldEntryWithCountryCode(t *testing.T) {
	for _, text := range []string{
		"call +14157322672 now", "Registrant Phone: +1.4157322671", "tel:+14157322676", "+1 415 732 2677", "+1-415-732-2677", "+1 (415) 732-2677", "(415) 732-2677", "415.732.2677", "call 1-415-732-2677",
	} {
		loc := phoneRe.FindStringIndex(text)
		if loc == nil {
			t.Fatal(text)
		}
		start := loc[0]
		if start > 0 && text[start-1] == '(' {
			start--
		}
		e, store := newTestEngine(t)
		real := text[start:loc[1]]
		token, err := store.GetOrCreateToken(real, tokenstore.EntityPhone)
		if err != nil {
			t.Fatal(err)
		}
		if out := hidden(t, e, text); strings.Contains(stripNonDigits(out), "732267") {
			t.Errorf("%q was sent as %q", text, out)
		}
		// As v1.0.0 sent it, in history.
		if old, want := e.Detokenize(strings.Replace(text, real, token, 1)), text; old != want {
			t.Errorf("the old placeholder of %q came back as %q", text, old)
		}
	}
}
