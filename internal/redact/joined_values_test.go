package redact

import (
	"strings"
	"testing"
)

func TestDetokenize_ManyPlaceholders(t *testing.T) {
	e, _ := newTestEngine(t)
	in := strings.Repeat("10.1.2.3 up\nweb.acmebank.com-x\n", 16000)
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if took := timeOf(func() { in = e.Detokenize(out) }); took > slowLimit() {
		t.Errorf("restoring took %v", took)
	}
	if strings.Contains(in, "198.18") {
		t.Error("not restored")
	}
}
