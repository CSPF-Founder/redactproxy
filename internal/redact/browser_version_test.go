package redact

import (
	"strings"
	"testing"
)

func TestIPv4_BrowserVersions(t *testing.T) {
	names := []string{"Chrome", "Chromium", "HeadlessChrome", "CriOS", "Edg", "EdgA", "EdgiOS", "Edge", "OPR", "Safari", "Firefox", "FxiOS", "Vivaldi", "YaBrowser", "SamsungBrowser"}
	var lines []string
	for _, n := range names {
		for _, v := range []string{"118.0.0.0", "10.1.2.3", "104.0.5112.102", "23.10.1.19"} {
			lines = append(lines, "User-Agent: Mozilla/5.0 (X11; Linux x86_64) "+n+"/"+v+" x", `"ua":"`+n+"/"+v+`"`, n+"/"+v)
		}
	}
	runLeakCases(t, same(lines...))
	var cases []leakCase
	for _, in := range []string{"nginx/10.1.2.3", "host/10.1.2.3", "MyChrome/10.1.2.3", "chrome-10.1.2.3", "/loot/Chrome/x/10.1.2.3", "Chrome at 10.1.2.3", "Safari 10.1.2.3", "smb://10.1.2.3/Chrome"} {
		cases = append(cases, leakCase{in, in, []string{"10.1.2"}, nil})
	}
	runLeakCases(t, cases)
	e, _ := newTestEngine(t)
	mustTokenize(t, e, "scan 118.0.0.7")
	if out := mustTokenize(t, e, "Chrome/118.0.0.0"); !strings.HasSuffix(out, "/118.0.0.0") {
		t.Errorf("once its network is known: %q", out)
	}
}
