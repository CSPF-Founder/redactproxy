package redact

import (
	"strings"
	"testing"
)

func TestJoinedEmails(t *testing.T) {
	gone := []string{"acmebank", "jane", "bob", "root"}
	runLeakCases(t, []leakCase{
		{"underscore, subdomain", "root@web.acmebank.com_root@web.acmebank.com", gone, nil},
		{"underscore", "jane@acmebank.com_bob@acmebank.com", gone, nil},
		{"hyphen", "jane@acmebank.com-bob@acmebank.com", gone, nil},
		{"dot", "jane@acmebank.com.bob@acmebank.com", gone, nil},
		{"two-part ending", "jane@acmebank.co.uk_bob@acmebank.co.uk", gone, nil},
		{"three", "x jane@acmebank.com_bob@acmebank.com-root@mail.acmebank.com y", gone, []string{"x ", " y"}},
		{"names with separators", "jane.a-b@acmebank.com_bob_c.d@acmebank.com", gone, nil},
		{"file name", "mbox_jane@acmebank.com_2024.eml", []string{"acmebank", "jane"}, []string{"_2024.eml"}},
		{"one after an address", "jane@acmebank.co.uk@bob@acmebank.com", gone, nil},
	})
}

func TestJoinedURLs(t *testing.T) {
	gone := []string{"acmebank", "10.4.5"}
	runLeakCases(t, []leakCase{
		{"two", "https://acmebank.comhttps://acmebank.com", gone, []string{"https://"}},
		{"host, then address", "https://portal.acmebank.comhttp://10.4.5.6/x", gone, []string{"https://portal.", "http://"}},
		{"addresses", "http://10.4.5.6http://10.4.5.7/x", gone, nil},
		{"three", "https://a.acmebank.comhttps://b.acmebank.comftp://c.acmebank.com/x", gone, []string{"https://a.", "https://b.", "ftp://c."}},
		{"two-part ending", "https://a.acmebank.co.ukldap://b.acmebank.co.uk", gone, []string{".co.ukldap://b."}},
		{"port and path", "https://acmebank.com:8443https://acmebank.com/ahttps://acmebank.com", gone, []string{":8443https://"}},
		{"email first", "bob@acmebank.comhttps://acmebank.com", append([]string{"bob"}, gone...), nil},
		{"JSON slashes", `https:\/\/acmebank.comhttps:\/\/acmebank.com`, gone, nil},
		{"URL-encoded", "https%3A%2F%2Facmebank.comhttps%3A%2F%2Facmebank.com", gone, nil},
		{"upper case", "https://acmebank.comHTTPS://acmebank.com", gone, nil},
	})
	e, _ := newTestEngine(t)
	for _, in := range []string{"https://acmebank.comhttps://github.com/x", "http://10.4.5.6http://github.com", "jane@acmebank.com_x"} {
		if found, err := e.Find(in); err != nil || len(found) == 0 {
			t.Errorf("Find(%q) = %v, %v", in, found, err)
		}
	}
	runLeakCases(t, same("https://github.comhttps://github.com", "10.4.5.6httpd", "see comhttps://"))
}

func TestDomainJoinedToUnderscore(t *testing.T) {
	gone := []string{"acmebank"}
	runLeakCases(t, []leakCase{
		{"scan file", "scan_portal.acmebank.com_80.txt", gone, []string{"scan_portal.", ".com_80.txt"}},
		{"plain", "acmebank.com_full.xml", gone, []string{".com_full.xml"}},
		{"two in a row", "acmebank.com_www.acmebank.com_diff", gone, []string{"_www.", "_diff"}},
		{"two-part ending", "nmap_acmebank.co.uk_tcp.gnmap", gone, []string{".co.uk_tcp.gnmap"}},
		{"longer name than the host", "portal.acmebank.com.si_x", gone, nil},
		{"another ending, once known", "https://acmebank.io/\ndirb_acmebank.io_80.txt", gone, []string{"dirb_", ".io_80.txt"}},
	})
	runLeakCases(t, same("self.org_id", "config.dev_mode", "request.app_name", "user.name_first", "torch.nn.net_g", "this.com_port",
		"foo.bar_baz", "github.com_backup", "scan_acmebank.io_80.txt"))
}

func TestDetokenize_ManyPlaceholders(t *testing.T) {
	e, _ := newTestEngine(t)
	in := strings.Repeat("10.1.2.3 up\nweb.acmebank.com-jane@acmebank.com\n", scaled(16000))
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
