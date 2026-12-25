package redact

import "testing"

// An IPv4 address written in hex at the end of an IPv6 one stays in hex.
func TestIPv6_MappedInHex(t *testing.T) {
	for _, text := range []string{"::ffff:a01:203", "0000:0000:0000:0000:0000:ffff:0a01:0203", "::FFFF:A01:203", "x ::ffff:a01:203/120", "::ffff:10.1.2.3"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); out == text {
			t.Errorf("%q was sent as it is", text)
		}
	}
}
