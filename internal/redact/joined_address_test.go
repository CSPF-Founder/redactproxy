package redact

import (
	"strings"
	"testing"
)

func TestAddressJoinedToUnderscore(t *testing.T) {
	gone := []string{"10.1.2"}
	runLeakCases(t, []leakCase{
		{"nmap_IP.xml", "nmap_10.1.2.3.xml", gone, []string{"nmap_", ".3.xml"}},
		{"IP_nmap.txt", "10.1.2.3_nmap.txt", gone, []string{".3_nmap.txt"}},
		{"nmap_IP_full.xml", "cat ./out/nmap_10.1.2.3_full.xml", gone, []string{"cat ./out/nmap_", "_full.xml"}},
		{"NMAP_tcp_IP.gnmap", "NMAP_tcp_10.1.2.3.gnmap", gone, []string{"NMAP_tcp_", ".gnmap"}},
		{"another tool", "burp_10.1.2.3.xml", gone, []string{"burp_", ".xml"}},
		{"payload", "shell_10.1.2.3.exe", gone, nil},
		{"port", "scan_10.1.2.3_443.txt", gone, []string{"_443.txt"}},
		{"two", "10.1.2.3_10.1.9.4_diff", []string{"10.1.2", "10.1.9"}, []string{"_diff"}},
		{"wildcard", "ls nmap_10.1.2.*", gone, []string{"nmap_", ".*"}},
		{"in JSON", `{"cmd":"cat a\nnmap_10.1.2.3.xml"}`, gone, []string{`\nnmap_`}},
		{"in a path of names", "/tmp/acme_10.1.2.3/loot_10.1.2.3.sh", gone, nil},
		{"end of a sentence", "see nmap_10.1.2.3.", gone, nil},
		{"known package version", "host 10.1.2.3\nfoo_10.1.2.9_amd64.deb", gone, []string{"_amd64.deb"}},
		{"public, version word", "version_54.210.11.12", []string{"54.210.11"}, nil},
	})
	runLeakCases(t, same(
		"foo_1.2.3.4_amd64.deb", "nmap_7.94.1.2-1.deb", "lib_1.2.3.4-1~bpo22.04.1_all.deb", "nmap_10.1.2.3.4.5",
		"version_10.3.6.0", "S15.10.2.13_A1_T10.js", "nmap_7.94.txt", "a_300.1.2.3_b", "bind_127.0.0.1.log", "nmap_1.2.3",
	))
}

// The model names a file after the placeholder address, and the agent must
// get the real name, whatever stands around it.
func TestAddressJoinedToUnderscore_ModelWritten(t *testing.T) {
	e, _ := newTestEngine(t)
	tok, err := e.Tokenize("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	for _, shape := range []string{"nmap_IP.xml", "IP_nmap.txt", "nmap_IP_full.xml", "a_IP_IP_b", "IP_IP", "nmap_IP", "x (nmap_IP) y", "nmap_IP.4.5"} {
		if got, want := e.Detokenize(strings.ReplaceAll(shape, "IP", tok)), strings.ReplaceAll(shape, "IP", "10.1.2.3"); got != want {
			t.Errorf("%s: got %q", shape, got)
		}
	}
	for _, s := range []string{"x" + tok, tok + "4567", tok + "x"} {
		if got := e.Detokenize(s); got != s {
			t.Errorf("%q restored to %q", s, got)
		}
	}
}

// Many file endings are domain endings too, and a domain keeps the labels
// in front of its registrable part: here, most of the address.
func TestFileNamedAfterAddress(t *testing.T) {
	gone := []string{"10.1.2"}
	runLeakCases(t, []leakCase{
		{"sh", "bash 10.1.2.3.sh", gone, []string{".3.sh"}},
		{"py", "10.1.2.3.py", gone, []string{".3.py"}},
		{"zip", "loot_10.1.2.3.zip", gone, []string{"loot_", ".3.zip"}},
		{"a real host", "10.1.2.3.acmecorp-fixture.com", []string{"10.1.2", "acmecorp"}, nil},
		{"a real host, joined", "x_10.1.2.3.acmecorp-fixture.com", []string{"10.1.2", "acmecorp"}, nil},
	})
}

func TestAddressAndPortInFileName(t *testing.T) {
	gone := []string{"10.1.2"}
	runLeakCases(t, []leakCase{
		{"high port", "scan_10.1.2.3.8080.txt", gone, []string{"scan_", ".3.8080.txt"}},
		{"common port", "nmap_10.1.2.3.443.xml", gone, []string{"nmap_", ".3.443.xml"}},
		{"ssh", "log_10.1.2.3.22", gone, []string{".3.22"}},
		{"two hosts", "tcpdump_10.1.2.3.51000_10.1.2.9.80.pcap", gone, []string{".3.51000_", ".9.80.pcap"}},
		{"a name before", "portal.10.1.2.3.sh", gone, []string{"portal.", ".3.sh"}},
		{"names before, joined", "run_a.portal.10.1.2.3.sh", gone, nil},
	})
	runLeakCases(t, same("nmap_10.1.2.3.4.5", "nmap_10.1.2.3.4", "nmap_10.1.2.3.443.1", "nmap_10.1.2.3.70000", "nmap_10.1.2.3.0443"))
}
