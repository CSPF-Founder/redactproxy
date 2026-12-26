package redact

import (
	"strings"
	"testing"
)

// The & of an HTML entity may itself be escaped, in a page's script: \x26#39;.
func TestPassword_BetweenEscapedEntities(t *testing.T) {
	const pw = "Harbor!Lamp42"
	for _, quote := range []string{`\x26#39;`, `\x26quot;`, `\u0026#39;`, `\u0026quot;`, `\\x26#39;`, `\x26#x27;`} {
		for _, form := range []string{"password=%P%", `"password":%P%`, "f(%password%:%P%)", "f(%password%: %P%, 1)"} {
			in := strings.ReplaceAll(strings.ReplaceAll(form, "%", quote), "P"+quote, pw+quote)
			e, _ := newTestEngine(t)
			out := mustTokenize(t, e, in)
			if strings.Contains(out, "Lamp42") || strings.Count(out, quote) != strings.Count(in, quote) {
				t.Errorf("%q -> %q", in, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q -> %q restored to %q", in, out, back)
			}
		}
	}
}
