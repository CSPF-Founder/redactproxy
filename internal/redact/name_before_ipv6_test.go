package redact

import (
	"strings"
	"testing"
)

func TestIPv6_AfterAName(t *testing.T) {
	for _, text := range []string{"dc01.acmebank.local::1234", "k.local::3445", "dc01.acmebank.com::4455 x", "backup.acmebank.com::data1", "host 2a03:2880:f12f:83::25", "x=::ffff:1", "a::2a03:2880:f12f:83::25"} {
		e, _ := newTestEngine(t)
		hidden(t, e, text)
	}
	e, _ := newTestEngine(t)
	if out := hidden(t, e, "at 2a03:2880:f12f:83::25"); out != "at fd00:c0de:0:1::25" {
		t.Errorf("sent as %q", out)
	}
}

// A reverse zone in front of a "[" is no name with "[.]" in it.
func TestSafeFlushPoint_ZoneBeforeBracket(t *testing.T) {
	e, _ := newTestEngine(t)
	know(t, e)
	for _, s := range []string{"0.18.198.in-addr.arpa[", "zone 0.18.198.in-addr.arpa[x"} {
		out := ""
		buf := []byte{}
		for i := range len(s) {
			buf = append(buf, s[i])
			n := e.SafeFlushPoint(buf)
			if b := strings.LastIndexAny(string(buf), " [") + 1; b < n {
				n = e.KeepWholeSpans(buf, b)
			}
			out += e.Detokenize(string(buf[:n]))
			buf = append([]byte{}, buf[n:]...)
		}
		out += e.Detokenize(string(buf))
		if want := e.Detokenize(s); out != want {
			t.Errorf("streamed %q, whole %q", out, want)
		}
	}
}
