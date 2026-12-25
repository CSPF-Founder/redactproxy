package redact

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestIPv4Forms(t *testing.T) {
	e, _ := newTestEngine(t)
	base := strings.TrimSuffix(hidden(t, e, "10.1.2.7"), ".7") // the network's placeholder
	for _, tt := range [][2]string{
		{"nmap 10.1.2/24", "nmap " + base + "/24"},
		{"q=10%2E1%2E2%2E3&x", "q=" + strings.ReplaceAll(base, ".", "%2E") + "%2E3&x"},
		{"q=10%2e1%2e2%2e3", "q=" + strings.ReplaceAll(base, ".", "%2e") + "%2e3"},
	} {
		if out := hidden(t, e, tt[0]); out != tt[1] {
			t.Errorf("%q was sent as %q, want %q", tt[0], out, tt[1])
		}
	}
	for _, text := range []string{"nmap 10.1.0-255.1-254", "nmap -sn 10.1-3.0-255.1", "scan 192.168.0-15.* now", "172.16-31.0.1-254"} {
		out := hidden(t, e, text)
		if strings.Contains(out, "10.1") || strings.Contains(out, "192.168") || strings.Contains(out, "172.16") {
			t.Errorf("%q was sent as %q", text, out)
		}
		if again := hidden(t, e, text); again != out {
			t.Errorf("%q has two placeholders", text)
		}
	}
	for _, text := range []string{"10_1_2_3", "python 3.10.2/25", "v1.2.3/24", "1.2-3.4.5", "10.2-1.3.4", "libfoo 10.1.2-3", "10.1.2/2024", "10.1.2/24/x", "date 10.12.24/25.12.24", "%2E%2E%2F", "1%2E2%2E3"} {
		fresh, _ := newTestEngine(t)
		if out := hidden(t, fresh, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestIPv6DevicePart(t *testing.T) {
	e, _ := newTestEngine(t)
	mac := hidden(t, e, "00:50:56:a1:b2:c3")
	d := strings.Split(mac, ":")
	eui := "ff:fe" + d[3] + ":" + strings.TrimLeft(d[4]+d[5], "0") // short form
	for _, text := range []string{"2001:470:1f0b:16ec:250:56ff:fea1:b2c3", "2001:470:1f0b:99:250:56ff:fea1:b2c3", "fe80::250:56ff:fea1:b2c3", "fe80::250:56ff:fea1:b2c3%eth0", "[2001:470:1f0b:16ec:250:56ff:fea1:b2c3]:443"} {
		out := hidden(t, e, text)
		if strings.Contains(out, "a1:b2c3") || !strings.Contains(out, eui) {
			t.Errorf("%q was sent as %q, the device is %s", text, out, mac)
		}
	}
	// Another long ending: the same on every network.
	a, b := hidden(t, e, "2001:470:1f0b:16ec:a8b1:77e2:19c4:5d3f"), hidden(t, e, "2001:470:1f0b:99:a8b1:77e2:19c4:5d3f")
	if strings.Contains(a+b, "5d3f") || a[len(a)-19:] != b[len(b)-19:] || a == b {
		t.Errorf("%q, %q", a, b)
	}
	// Short ones say nothing about the device.
	for _, end := range []string{"::1", "::15", "::abcd"} {
		if out := hidden(t, e, "2001:470:1f0b:16ec"+end); !strings.HasSuffix(out, end) {
			t.Errorf("%s was sent as %q", end, out)
		}
	}
	// A placeholder of an older version, with the real ending in it.
	tok, err := e.store.GetOrCreateToken("200104701f0b0077", tokenstore.EntityIPv6Network)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Detokenize(netip.MustParseAddr(tok + ":a8b1:77e2:19c4:5d3f").String()); got != "2001:470:1f0b:77:a8b1:77e2:19c4:5d3f" {
		t.Errorf("an older placeholder came back as %q", got)
	}
}

func TestIPv6Spelling(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, text := range []string{
		"2001:470:1F0B:16EC::15", "2001:0470:1f0b:16ec:0000:0000:0000:0015", "2001:470:1f0b:16ec:0:0:0:15", "2001:0470:1F0B:16EC:0000:0000:0000:0015",
		"2001:470:1F0B:16EC:A8B1:77E2:19C4:5D3F", "2001:0470:1f0b:0016:a8b1:07e2:19c4:5d3f", "2001:470:1f0b:16ec::15",
	} {
		if out := hidden(t, e, "at "+text+", up"); strings.Contains(strings.ToLower(out), "1f0b") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
