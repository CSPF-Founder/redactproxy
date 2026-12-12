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
