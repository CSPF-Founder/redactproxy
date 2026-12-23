package redact

import (
	"strings"
	"testing"
)

func TestMACForms(t *testing.T) {
	gone := []string{"a1-b2", "A1-B2", "a1:b2", "A1:B2", "56a1", "56A1", "50-56-", "50:56:"}
	runLeakCases(t, []leakCase{
		{"Windows", "   Physical Address. . . : 00-50-56-A1-B2-C3\r\n", gone, []string{" : 02-00-00-"}},
		{"arp -a", "  10.1.2.3    00-50-56-a1-b2-c3     dynamic", gone, nil},
		{"colons, capitals", "00:50:56:A1:B2:C3", gone, nil},
		{"colons", "00:50:56:a1:b2:c3", gone, nil},
		{"Cisco arp", "Internet  10.1.2.3   5   0050.56a1.b2c3  ARPA   Vlan1", gone, nil},
		{"Cisco, capitals", "MAC 0050.56A1.B2C3", gone, nil},
		{"Cisco, once known", "00-50-56-A1-B2-C3\nport 0050.56a1.b2c3 x", gone, nil},
		{"digits only, with a label", "MAC: 00-50-56-12-34-56", []string{"50-56-12"}, nil},
	})
	runLeakCases(t, same(
		"backup-23-12-22-10-30-15.tar", "12-22-10-30-15-00", "00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF", "0050.56a1.b2c3", "0000.0000.0000 mac", "range 1234.5678.9abc x",
		"a1-b2-c3-d4-e5-f6-07-18-29-30", "SHA1 aa-bb-cc-dd-ee-ff-00-11", "1.0050.56a1.b2c3.4 mac", "x00-50-56-A1-B2-C3x",
	))
	// One address, one placeholder, whatever the spelling, and the model
	// may change it.
	e, _ := newTestEngine(t)
	dash, err := e.Tokenize("00-50-56-A1-B2-C3")
	if err != nil {
		t.Fatal(err)
	}
	colon, _ := e.Tokenize("00:50:56:a1:b2:c3")
	if strings.ToLower(strings.ReplaceAll(dash, "-", ":")) != colon {
		t.Errorf("%q and %q", dash, colon)
	}
	d := strings.ReplaceAll(colon, ":", "")
	for in, want := range map[string]string{
		colon: "00:50:56:a1:b2:c3", strings.ToUpper(colon): "00:50:56:A1:B2:C3", strings.ToLower(dash): "00-50-56-a1-b2-c3",
		d[:4] + "." + d[4:8] + "." + d[8:]: "0050.56a1.b2c3", "02:00:00:00:00:00": "02:00:00:00:00:00", "eth_" + colon + "_x": "eth_00:50:56:a1:b2:c3_x",
	} {
		if got := e.Detokenize(in); got != want {
			t.Errorf("%q restored to %q, want %q", in, got, want)
		}
	}
}
