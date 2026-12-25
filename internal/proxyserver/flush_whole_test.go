package proxyserver

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A whole placeholder may end as another one starts, or as "DC", which starts
// a name of LDAP. It is not cut there.
func TestTextFlush_EndOfAPlaceholder(t *testing.T) {
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	e := redact.New(store, redact.DefaultDetectors()...)
	var all strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&all, "ID 00-50-56-B9-%02X-%02X, +49 30 9%05d %d | x\n", i/256, i%256, 10007+i*13, i%10)
	}
	sent, err := e.Tokenize(all.String())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent, "DC, ") {
		t.Fatal("no placeholder ends in DC")
	}
	want := strings.Split(all.String(), "\n")
	for i, line := range strings.Split(sent, "\n") {
		var out strings.Builder
		var buf []byte
		for _, c := range []byte(line) {
			buf = append(buf, c)
			n := e.SafeFlushPoint(buf)
			if b := textFlushBoundary(buf); b < n {
				n = e.KeepWholeSpans(buf, b)
			}
			out.WriteString(e.Detokenize(string(buf[:n])))
			buf = append(buf[:0], buf[n:]...)
		}
		out.WriteString(e.Detokenize(string(buf)))
		if out.String() != want[i] {
			t.Errorf("%q, sent as %q, came back as %q", want[i], line, out.String())
		}
	}
}
