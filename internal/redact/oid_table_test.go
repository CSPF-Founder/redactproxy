package redact

import "testing"

func TestOIDTableIndex_AddressRedacted(t *testing.T) {
	const pre = "1.3.6.1.2.1."
	runLeakCases(t, []leakCase{
		{"ipAddrTable", "." + pre + "4.20.1.1.10.20.30.40 = IpAddress: 10.20.30.40", []string{"10.20.30"}, []string{"." + pre + "4.20.1.1.198.18."}},
		{"iso form", "iso.3.6.1.2.1.4.20.1.1.10.20.30.40 = IpAddress: 10.20.30.40", []string{"10.20.30"}, []string{"iso.3.6.1.2.1.4.20.1.1."}},
		{"ipRouteTable", "." + pre + "4.21.1.7.10.20.30.0 = x", []string{"10.20.30"}, nil},
		{"ipNetToMedia", "." + pre + "4.22.1.2.12.10.20.30.41 = Hex-STRING: x", []string{"10.20.30"}, []string{"4.22.1.2.12."}},
		{"udpTable", "." + pre + "7.5.1.1.10.20.30.40.161 = x", []string{"10.20.30"}, []string{".40.161"}},
		{"tcpConnTable", "." + pre + "6.13.1.1.10.20.30.40.22.10.77.30.5.5555 = 5", []string{"10.20.30", "10.77.30"}, []string{".40.22.", ".5.5555"}},
	})
	runLeakCases(t, same("1.3.6.1.4.1.311.21.8", ".1.3.6.1.2.1.1.1.0 = STRING: x", "iso.3.6.1.2.1.1.1.0 = STRING: x",
		"iso.3.6.1.4.1.8072.3.2.10", ".1.3.6.1.2.1.4.20.1.1.127.0.0.1 = x"))
}
