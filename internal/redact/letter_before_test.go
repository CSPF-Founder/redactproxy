package redact

import "testing"

// A value right behind a letter comes back, and is hidden there.
func TestValue_RightBehindALetter(t *testing.T) {
	for _, v := range []string{"$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234", "$krb5tgs$23$*svc$ACMEBANK.LOCAL$x/db01*$0123456789abcdef0123456789abcdef$0123456789abcdef0123456789abcdef0123456789abcdef", "::ffff:a14:40b", "+1415-732-2671"} {
		for _, before := range []string{"x", "Host", "to"} {
			e, _ := newTestEngine(t)
			out := mustTokenize(t, e, before+v)
			if out == before+v {
				t.Errorf("%q is sent", before+v)
			}
			if back := e.Detokenize(out); back != before+v {
				t.Errorf("%q -> %q restored to %q", before+v, out, back)
			}
		}
	}
}
