package redact

import (
	"strings"
	"testing"
)

// A match that counts only once its value is known must not hide another
// one while it does not count.
func TestSettle_DecliningMatchHidesNothing(t *testing.T) {
	for _, text := range []string{
		"/loot/10.20.30.40.acmebank.com/index.html",
		"/loot/ip-10-20-30-40.acmebank.com/x",
		"cat ./10.20.30.40.acmebank.com/index.html",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, "10.20.30") || strings.Contains(out, "10-20-30") || strings.Contains(out, "acmebank") {
			t.Errorf("%q was sent as %q", text, out)
		}
		if found, err := e.Find(text); err != nil || len(found) == 0 {
			t.Errorf("Find(%q): %v, %v", text, found, err)
		}
	}
	// A file named after an address keeps the rest of its name, on its own
	// and in a path.
	for _, name := range []string{"nmap", "tar.gz", "report.sh", "scan.py", "xml", "notes.md", "gnmap.zip"} {
		e, _ := newTestEngine(t)
		text := "/loot/10.20.30.40." + name + " and 10.20.30.40." + name + " and ./10.20.30.40." + name
		out := hidden(t, e, text)
		if strings.Contains(out, "10.20.30") || strings.Count(out, ".40."+name) != 3 {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	// Without an address a name in a path stays, until it is known.
	e, _ := newTestEngine(t)
	if out := hidden(t, e, "/loot/acmebank.com/index.html"); out != "/loot/acmebank.com/index.html" {
		t.Errorf("sent as %q", out)
	}
	if out := hidden(t, e, "ping acmebank.com; ls /loot/acmebank.com/"); strings.Contains(out, "acmebank") {
		t.Errorf("sent as %q", out)
	}
}
