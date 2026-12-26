package redact

import (
	"strings"
	"testing"
)

// A placeholder is restored however its separators or "+" are escaped, also
// by a model that saw it written plainly.
func TestEscapedNumber_Restored(t *testing.T) {
	for _, form := range []string{"name=x&phone=%s&z=1", `{"p":"%s"}`, "curl -d phone=%s https://203.0.113.9/"} {
		for _, plus := range []string{"%2B", "%2b", "%252B", `\u002b`, `\x2b`, `\\u002b`} {
			for _, number := range []string{"4530123456", "14157322671", "919845012345"} {
				text := strings.Replace(form, "%s", plus+number, 1)
				e, _ := newTestEngine(t)
				if out := hidden(t, e, text); strings.Contains(out, number) {
					t.Errorf("%q was sent as %q", text, out)
				}
				e, _ = newTestEngine(t)
				sent := hidden(t, e, "phone +"+number)
				written := strings.Replace(form, "%s", strings.Replace(strings.TrimPrefix(sent, "phone "), "+", plus, 1), 1)
				if back := e.Detokenize(written); back != text {
					t.Errorf("%q, written by a model, came back as %q", written, back)
				}
			}
		}
	}
	e, _ := newTestEngine(t)
	area, rest, _ := strings.Cut(strings.TrimPrefix(hidden(t, e, "phone 212-736-5000"), "phone "), "-")
	for written, want := range map[string]string{
		"p=%28" + area + "%29%20" + rest:                                  "p=%28212%29%20736-5000",
		"(" + area + ")&nbsp;" + rest:                                     "(212)&nbsp;736-5000",
		"p=" + area + "+" + rest:                                          "p=" + area + "+" + rest, // not a form's
		"p=%2B1+" + area + "+" + strings.ReplaceAll(rest, "-", "+") + "&": "p=%2B1+212+736+5000&",
	} {
		if back := e.Detokenize(written); back != want {
			t.Errorf("%q came back as %q, want %q", written, back, want)
		}
	}
	// A cut in an answer that is still arriving is not inside it.
	whole := []byte("(" + area + ")&nbsp;" + rest + " is it")
	for n := 2; n < len(whole)-7; n++ {
		if at := e.KeepWholeSpans(whole, n); at > 1 {
			t.Errorf("cut at %d of %q", at, whole)
		}
	}
}
