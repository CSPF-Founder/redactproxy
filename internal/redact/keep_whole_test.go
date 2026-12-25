package redact

import (
	"strings"
	"testing"
)

// Keeping one value whole must not cut the one before it: "0113 415.7" looks
// like the start of a British number, and "0113" ends an American one.
func TestKeepWholeSpans_TwoInARow(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, last := range []string{"0113", "0115", "0101", "0182"} {
		buf := "+1-460-555-" + last + " 415.7"
		if n := e.KeepWholeSpans([]byte(buf), 16); n != 0 && n != 1 && n != 3 && n != 16 {
			t.Errorf("%q is cut at %d", buf, n)
		}
	}
}

// openssl prints a name with spaces around "=" and after ",".
func TestSafeFlushPoint_SpacedNames(t *testing.T) {
	for _, real := range []string{"DC = local, DC = acmebank", "issuer=DC = com, DC = acmebank, CN = CA", "CN = x, DC = acmebank, DC = com", "subject=CN = dc01, DC = corp, DC = acmebank, DC = com\nnext", "dc=acmebank,dc=com and more", "the DC = main one, DC"} {
		e, _ := newTestEngine(t)
		s, err := e.Tokenize(real)
		if err != nil {
			t.Fatal(err)
		}
		for size := 1; size < 9; size++ {
			out, buf := "", []byte{}
			for i := 0; i < len(s); i += size {
				buf = append(buf, s[i:min(len(s), i+size)]...)
				n := e.SafeFlushPoint(buf)
				if b := strings.LastIndexAny(string(buf), " ,\n") + 1; b < n {
					n = e.KeepWholeSpans(buf, b)
				}
				out += e.Detokenize(string(buf[:n]))
				buf = append([]byte{}, buf[n:]...)
			}
			if out += e.Detokenize(string(buf)); out != e.Detokenize(s) {
				t.Errorf("%d at a time: %q came back as %q", size, s, out)
			}
		}
	}
}
