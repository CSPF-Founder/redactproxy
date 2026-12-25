package redact

import (
	"strings"
	"testing"
)

// The name of a known email address on its own.
func TestMailName_KnownAddress(t *testing.T) {
	for _, f := range []string{
		"/home/jane.roe/", `C:\Users\jane.roe\`, `{"p":"C:\\Users\\jane.roe\\x"}`, "user jane.roe", "login jane.roe, ok", "jane.roe", "(jane.roe)", "owner: jane.roe.", "%2Fhome%2Fjane.roe%2F", `"a\njane.roe\nb"`, "ssh jane.roe@10.20.4.11", "Jane.Roe logged in", "JANE.ROE",
		"+jane.roe", "jane.roe's files", "jane.roe:x:1001",
	} {
		unchanged(t, strings.ReplaceAll(f, "@10.20.4.11", "@host"))
		for _, known := range []string{"mail jane.roe@acmebank.com now", "mail jane.roe@gmail.com now"} {
			for _, text := range []string{known + "\n" + f, f + "\n" + known} {
				sent, back := sendOnce(t, text)
				if strings.Contains(strings.ToLower(sent), "jane.roe") || back != text {
					t.Errorf("%q was sent as %q and came back as %q", text, sent, back)
				}
			}
			e, _ := newTestEngine(t)
			_, _ = e.Tokenize(f)
			_, _ = e.Tokenize(known)
			if again, _ := e.Tokenize(f); strings.Contains(strings.ToLower(again), "jane.roe") || e.Detokenize(again) != f {
				t.Errorf("%q was sent later as %q, back as %q", f, again, e.Detokenize(again))
			}
		}
	}
	// One placeholder, with the address or without.
	e, _ := newTestEngine(t)
	if out, _ := e.Tokenize("jane.roe@acmebank.com jane.roe"); strings.Fields(out)[1] != strings.Split(out, "@")[0] {
		t.Errorf("two placeholders: %q", out)
	}
	for _, c := range [][2]string{
		{"jane.roe", "jane.roe(x)"}, {"jane.roe", "jane.roe ()"}, {"jane.roe", "jane.roe=1"}, {"jane.roe", "jane.roe = 1"}, {"jane.roe", "x.jane.roe"}, {"jane.roe", "jane.roe.x"}, {"jane.roe", "jane.roe.example.com"}, {"jane.roe", "jane.roes"}, {"jane.roe", "xjane.roe"},
		{"jane.roe", "jane.roe_x"}, {"jane.roe", "jane.roe-x"}, {"jane.roe", "jane.roe2"}, {"jane.roe", "$jane.roe"}, {"jane.roe", "jane.roe@example.com"},
		{"john.doe", "john.doe"}, {"first.last", "first.last"}, {"your.name", "your.name"}, {"config.value", "config.value"}, {"open.file.name", "open.file.name"},
		{"1234", "1234"}, {"test3", "test3"}, {"i18n", "i18n"}, {"addr2", "addr2"}, {"local_part", "local_part"}, {"jdoe", "jdoe"}, {"j.roe", "j.roe"}, {"jane.roe2", "jane.roe2"},
	} {
		if sent, _ := sendOnce(t, "<"+c[0]+"@acmebank.com>\n"+c[1]); !strings.HasSuffix(sent, "\n"+c[1]) {
			t.Errorf("%q was sent as %q", c[1], sent)
		}
	}
	if out := mailNames("foo.bar aa.bb.cc.dd a.roe"); out != nil {
		t.Errorf("found %v", out)
	}
}
