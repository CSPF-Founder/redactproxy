package redact

import (
	"strings"
	"testing"
)

// macOS and BSD print a MAC address without leading zeros.
func TestShortMAC(t *testing.T) {
	const arp = "? (10.1.2.3) at 0:50:56:b9:1c:7e on en0 ifscope [ethernet]"
	e, _ := newTestEngine(t)
	full := hidden(t, e, "00:50:56:b9:1c:7e")
	groups := strings.Split(full, ":")
	for i, g := range groups {
		if g[0] == '0' {
			groups[i] = g[1:]
		}
	}
	short := strings.Join(groups, ":")
	if out := hidden(t, e, arp); !strings.Contains(out, " at "+short+" on ") {
		t.Errorf("sent as %q, want %q in it", out, short)
	}
	if out := hidden(t, e, "at 0:50:56:B9:1C:7E on"); !strings.EqualFold(out, "at "+short+" on") {
		t.Errorf("sent as %q", out)
	}
	for in, want := range map[string]string{short: "0:50:56:b9:1c:7e", full: "00:50:56:b9:1c:7e", "x " + short + ", " + full: "x 0:50:56:b9:1c:7e, 00:50:56:b9:1c:7e"} {
		if got := e.Detokenize(in); got != want {
			t.Errorf("%q came back as %q, want %q", in, got, want)
		}
	}
	// Hidden, and back as written, for any of them.
	for _, text := range []string{
		arp, "ether 8:0:27:a1:b2:c3 txqueuelen", "0:50:56:9:1c:7e", "0:50:56:09:1c:7e", "at 0:50:56:09:1c:7e on", "\tether 0:1C:42:0:0:8", "at 1:2:3:4:5:6 on en0", "ether 8:0:27:10:20:30",
		`{"mac":"0:50:56:b9:1c:7e"}`, `at 0:50:56:b9:1c:7e\n? (10.1.2.4)`, "a4:5e:60:b9:1:7e", "eth_0:50:56:b9:1c:7e_x",
	} {
		for range 5 { // placeholders are random
			e, _ := newTestEngine(t)
			out := hidden(t, e, text)
			if m := shortMACRe.FindString(text); m == "" || strings.Contains(out, m) {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
	}
	// Digits alone, once known.
	e, _ = newTestEngine(t)
	unchanged(t, "row 8:0:27:10:20:30 x")
	hidden(t, e, "00:50:56:b9:1c:7e 08:00:27:10:20:30")
	for _, text := range []string{"row 8:0:27:10:20:30 x", "row 8:00:27:10:20:30 x"} {
		if out := hidden(t, e, text); strings.Contains(out, "27:10:20") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestShortMAC_NotOne(t *testing.T) {
	unchanged(t,
		"1:2:3:4:5:6", "ratio 1:2:3:4:5:6", "12:30:5", "at 12:30:5", "10:9:8:7:6:5 and", "0:50:56:b9:1c", "0:50:56:b9:1c:7e:1", "1:0:50:56:b9:1c:7e", "x0:50:56:b9:1c:7e", "0:50:56:b9:1c:7eg", "0:50:56:b9:1c:7e:",
		":0:50:56:b9:1c:7e", "0:0:0:0:0:0", "at 0:0:0:0:0:0 on", "at ff:ff:ff:ff:ff:ff on", "::1", "a:b:c:d:e:f", `getopts "a:b:c:d:e:f"`, "2024-1-2 1:2:3", "SHA1 0:1:2:3:4:5:6:7:8:9:aa",
	)
	// IPv6 is found as such.
	e, _ := newTestEngine(t)
	for _, text := range []string{"2a03:2880:f12f:83:1:2:3:25", "2a03:2880:1:2::5", "2a03:2880:1:2:3::"} {
		if out := hidden(t, e, text); !strings.HasPrefix(out, "fd00:c0de:") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestShortMAC_LearnedLaterAndAllowed(t *testing.T) {
	checkLearnedLater(t, [][3]string{{"row 8:0:27:10:20:30 x", "08:00:27:10:20:30", "27:10:20"}})
	for _, allow := range []string{"0:50:56:b9:1c:7e", "00:50:56:b9:1c:7e"} {
		e, _ := newTestEngine(t)
		e.SetAllowPatterns(literal(allow))
		if out := hidden(t, e, "at 0:50:56:b9:1c:7e on"); out != "at 0:50:56:b9:1c:7e on" {
			t.Errorf("%s allowed: sent as %q", allow, out)
		}
	}
}
