package redact

import (
	"regexp"
	"strings"
	"testing"
)

func TestNamespacesLeftAlone(t *testing.T) {
	runLeakCases(t, same(
		"(New-Object System.Net.WebClient).DownloadString(x)", "[System.IO.File]::ReadAllText(p)", "using System.IO;", "using System.Net;", "Import System.Management.Automation",
		"Microsoft.Win32.Registry", "Windows.Management.Deployment", "import java.net.URL;", "java.io.File f = new java.io.File(x)", "javax.net.ssl.SSLException: x", "android.net.Uri",
		"import org.apache.commons.io.FileUtils;", "org.apache.commons.io", "com.google.common.io.Files", "at java.net.Socket.connect(Socket.java:1)", "bin/System.IO.Compression.dll",
	))
	runLeakCases(t, []leakCase{
		{"URL", "https://system.io/x", []string{"system.io"}, nil},
		{"email", "bob@java.net", []string{"bob"}, nil},
		{"a host under one", "www.system.io mail.java.net:25", []string{"system.io", "java.net"}, nil},
		{"lower case", "system.io is up", []string{"system.io"}, nil},
		{"a client's package", "com.acmebank.app", []string{"acmebank"}, nil},
	})
	// With a common ending in lower case it is a host.
	for _, in := range []string{"System.Acmebank.com", "Microsoft.Acmebank.co.uk", "java.Acmebank.com.au", "Windows.Acmebank.org"} {
		c, _ := newTestEngine(t)
		out, err := c.Tokenize(in)
		if err != nil || strings.Contains(strings.ToLower(out), "acmebank") || c.Detokenize(out) != strings.ToLower(in) {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
	// A client's own domain wins in every spelling.
	dets := FilterDetectors(DefaultCategorizedDetectorsWithForcedDomains(map[string]bool{"system.io": true}), nil)
	e, _ := newTestEngineWithDetectors(t, append(dets, NewBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)java")})))
	for _, in := range []string{"System.IO.File", "java.net.URL"} {
		if out, err := e.Tokenize(in); err != nil || out == in || strings.Contains(out, "java") {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
}
