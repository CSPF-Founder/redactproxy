package redact

import (
	"errors"
	"fmt"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// With no IPv4 placeholder left, an address written with escaped dots
// must block the request like the plain form, every time it is sent.
func TestTokenize_EscapedDotsFailClosedWhenPoolExhausted(t *testing.T) {
	e, _ := newTestEngine(t)
	var err error
	for i := 0; i < 600 && err == nil; i++ {
		_, err = e.Tokenize(fmt.Sprintf("host 11.%d.%d.5", i/250, i%250))
	}
	if !errors.Is(err, tokenstore.ErrIPv4Exhausted) {
		t.Fatalf("pool not exhausted: %v", err)
	}
	for _, in := range []string{`grep 172\.16\.9\.40`, `grep 172\\.16\\.9\\.40`} {
		for i := 0; i < 2; i++ { // the second call must not find a cached result
			if out, err := e.Tokenize(in); !errors.Is(err, tokenstore.ErrIPv4Exhausted) {
				t.Fatalf("try %d: Tokenize(%q) = %q, %v; want ErrIPv4Exhausted", i, in, out, err)
			}
		}
	}
}
