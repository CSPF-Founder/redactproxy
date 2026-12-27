package redact

import (
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Go writes "<" as "\u003c" in JSON.
func TestEmail_AfterWrittenRune(t *testing.T) {
	token := regexp.MustCompile(regexp.QuoteMeta(tokenstore.TokenEmailLocalPrefix) + `[0-9a-f]{12}`)
	e, _ := newTestEngine(t)
	want := token.FindString(hidden(t, e, "jane@acmebank.com"))
	for _, text := range []string{
		`\u003cjane@acmebank.com\u003e`, `{"a":"Jane \u003cjane@acmebank.com\u003e"}`, `\\u003cjane@acmebank.com\\u003e`, `\u0022jane@acmebank.com\u0022`, `\x3cjane@acmebank.com\x3e`, `\u003cjane%40acmebank.com`,
	} {
		out := hidden(t, e, text)
		if got := token.FindString(out); got != want {
			t.Errorf("%q was sent as %q, want %s", text, out, want)
		}
		if head, _, _ := strings.Cut(text, "jane"); !strings.HasPrefix(out, head) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
