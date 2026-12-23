package redact

import (
	"strings"
	"testing"
)

// File and action names on a filename-like TLD in the places a pentest
// session prints them: a URL path, a query string, grep -n output and a
// label. None of them is a host.
func TestFilenameCollisionTLDs_PathQueryAndGrepContexts(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, in := range []string{
		"GET /JavaVulnerableLab/UsernameCheck.do?username=x",
		"the page calls `UsernameCheck.do?username=` and `EmailCheck.do?email=`",
		"/app/Login.do: 302",
		"notes.md:12:jump host",
		"occurrences in notes.md: 2",
		"For UsernameCheck.do: GET, POST supported",
		"see findings.md:",
		"parse.py?debug=1 and items[0].md?x=1",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if out != in {
			t.Errorf("changed %q to %q", in, out)
		}
	}
}

// A real domain on one of those TLDs is still a domain where a host is
// written: with a port, a trailing "/", a scheme, or a bare "?".
func TestFilenameCollisionTLDs_HostContextsStillRedacted(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, tc := range []struct{ in, real string }{
		{"connect to acmeclient.do:8443 now", "acmeclient.do"},
		{"curl acmeclient.do/login", "acmeclient.do"},
		{"https://acmeclient.md?q=1", "acmeclient.md"},
		{"is it hosted at acmeclient.sh? yes", "acmeclient.sh"},
		{"nc acmeclient.do:22", "acmeclient.do"},
	} {
		out, err := e.Tokenize(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, tc.real) {
			t.Errorf("%q: domain left in clear: %q", tc.in, out)
		}
	}
}

// Once a name was redacted somewhere as a domain, a path mention of the
// same name used to be redacted too. A path segment is now always left.
func TestFilenameCollisionTLDs_PathSegmentAfterDomainUse(t *testing.T) {
	e, _ := newCorpusEngine(t)
	if _, err := e.Tokenize("https://usernamecheck.do/"); err != nil {
		t.Fatal(err)
	}
	in := "GET /JavaVulnerableLab/usernamecheck.do?username=x"
	out, err := e.Tokenize(in)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Errorf("changed %q to %q", in, out)
	}
}

// Found in review: after "//" a name is a host, whatever the scheme, or
// with none (a protocol-relative URL), and was left as a filename.
func TestFilenameCollisionTLDs_AfterDoubleSlash(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for _, in := range []string{"see //clientbank.md/login", "ssh://clientbank.sh/ now", "ldap://clientbank.in/ ok", "wss://clientbank.ai:8443/"} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "clientbank") {
			t.Errorf("%q: host left in clear: %q", in, out)
		}
	}
	// A doubled slash inside a path is still a path, and a bare
	// "//CLAUDE.md" is a filename (found in review of the first version).
	for _, in := range []string{"see AGENTS.md: rules", "GET /app/Login.do?x=1",
		"run /opt/app//deploy.sh and cat src//README.md", "see //CLAUDE.md", "x=$DIR//notes.md"} {
		if out, _ := e.Tokenize(in); out != in {
			t.Errorf("changed %q to %q", in, out)
		}
	}
}

// A password or email that ends like a filename is still redacted: the
// domain detector's filename rule must not hide another detection.
func TestFilenameCollisionTLDs_OtherDetectionsKept(t *testing.T) {
	e, _ := newCorpusEngine(t)
	for in, secret := range map[string]string{
		"password=Winter2024.md": "Winter2024.md",
		"password: Hunt3r#x.py":  "Hunt3r#x.py",
		"jane@clientbank.md":     "jane",
	} {
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, secret) {
			t.Errorf("%q: %q left in clear: %q", in, secret, out)
		}
	}
}
