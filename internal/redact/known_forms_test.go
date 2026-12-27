package redact

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// know makes the network of 10.1.2.3 known and returns its placeholder.
func know(t *testing.T, e *Engine) string {
	t.Helper()
	return strings.TrimSuffix(hidden(t, e, "host 10.1.2.3")[len("host "):], ".3")
}

// checkKnownForm checks form, in which "NET" stands for the network, before
// and after it is known. write writes a network the way the form does.
func checkKnownForm(t *testing.T, forms, never []string, write func(network string) string) {
	t.Helper()
	for _, extended := range []bool{false, true} {
		e, store := newTestEngine(t)
		if extended {
			fillIPv4Pool(t, store)
		}
		at := func(form, network string) string { return strings.ReplaceAll(form, "NET", write(network)) }
		for _, form := range append(append([]string(nil), forms...), never...) {
			if real := at(form, "10.1.2"); hidden(t, e, real) != real {
				t.Errorf("%q was replaced though the network is not known", real)
			}
		}
		token := know(t, e)
		if extended != strings.HasPrefix(token, tokenstore.TokenIPNetworkOverflowPrefix) {
			t.Fatalf("extended %v: placeholder %q", extended, token)
		}
		for _, form := range forms {
			if out, want := hidden(t, e, at(form, "10.1.2")), at(form, token); out != want {
				t.Errorf("%q was sent as %q, want %q", at(form, "10.1.2"), out, want)
			}
		}
		for _, form := range never {
			if real := at(form, "10.1.2"); hidden(t, e, real) != real {
				t.Errorf("%q was sent as %q", real, hidden(t, e, real))
			}
		}
		// Known only from the same text.
		if !extended {
			e, _ := newTestEngine(t)
			for _, form := range forms {
				if out := hidden(t, e, at(form, "10.1.2")+" of 10.1.2.77"); strings.Contains(out, write("10.1.2")) {
					t.Errorf("%q beside its address was sent as %q", at(form, "10.1.2"), out)
				}
			}
		}
	}
}

func fillIPv4Pool(t *testing.T, store *tokenstore.Store) {
	t.Helper()
	for i := range 512 {
		if _, err := store.GetOrCreateToken(fmt.Sprintf("172.%d.%d", 16+i/256, i%256), tokenstore.EntityIPNetwork); err != nil {
			t.Fatal(err)
		}
	}
	store.SetExtendedIPv4Pool(true)
}

// literal compiles a value the way a rule's plain entry is.
func literal(value string) []*regexp.Regexp {
	return []*regexp.Regexp{regexp.MustCompile("(?i)^" + regexp.QuoteMeta(value) + "$")}
}

func TestUnderscoreAddress(t *testing.T) {
	checkKnownForm(t, []string{
		"scan_NET_3.txt", "NET_9", "scans/NET_0_24.xml", "nmap_NET_3_8080.xml", "NET_3_20241225.log", "x-NET_3-y", `C:\scans\NET_3.txt`, "https://portal.example.com/NET_3.html",
		"host_NET_255", `a\nNET_3`, "NET_3 and NET_4", "NET_3_tcp.nmap", "jdoe_NET_3", "loot-12:NET_3", "NET_3.zip", "scan_NET_3.sh", "NET_3_10.9.8.7x",
	}, []string{
		"vNET_3", "2024_NET_3", "NET_300", "1NET_3", "NET_3_4_5", "NET_3_4", "version_NET_3", "xNET_3", "NET_3x", "0.NET_3", "NET_3.5", "NET_03", "NET_", "NET",
	}, func(n string) string { return strings.ReplaceAll(n, ".", "_") })
}

// The model writes a placeholder it was sent with dots in these forms.
func TestKnownForms_WrittenByModel(t *testing.T) {
	e, _ := newTestEngine(t)
	p := strings.Split(know(t, e), ".")
	for sent, want := range map[string]string{
		"cat out/scan_" + strings.Join(p, "_") + "_77.txt": "cat out/scan_10_1_2_77.txt",
		`\n` + strings.Join(p, "_") + "_3":                 `\n10_1_2_3`,
		"198_18_77_3 240_1_2_3":                            "198_18_77_3 240_1_2_3",
	} {
		if got := e.Detokenize(sent); got != want {
			t.Errorf("%q came back as %q, want %q", sent, got, want)
		}
	}
}

func TestKnownForms_Allowed(t *testing.T) {
	for _, allow := range []string{"10.1.2", "10.1.2.0/24"} {
		e, _ := newTestEngine(t)
		know(t, e)
		e.SetAllowPatterns(literal(allow))
		for _, text := range []string{"scan_10_1_2_3.txt"} {
			if out := hidden(t, e, text); out != text {
				t.Errorf("%s allowed: %q was sent as %q", allow, text, out)
			}
		}
	}
}

// What was sent before the value was known changes with it.
func TestKnownForms_LearnedLater(t *testing.T) {
	checkLearnedLater(t, [][3]string{
		{"scan_10_1_2_3.txt", "10.1.2.9 is up", "10_1_2"},
	})
}

// checkLearnedLater reads each text and then the one that makes its value
// known, the third.
func checkLearnedLater(t *testing.T, cases [][3]string) {
	t.Helper()
	for _, c := range cases {
		e, _ := newTestEngine(t)
		p := e.NewPass()
		for _, text := range c[:2] {
			if _, err := p.Tokenize(text); err != nil {
				t.Fatal(err)
			}
		}
		if !p.Stale() {
			t.Errorf("%q: the request is not walked again", c[0])
		}
		if out := hidden(t, e, c[0]); strings.Contains(out, c[2]) {
			t.Errorf("%q was sent as %q", c[0], out)
		}
	}
}

// literalAnywhere compiles a value the way a block entry is.
func literalAnywhere(value string) []*regexp.Regexp {
	return []*regexp.Regexp{regexp.MustCompile("(?i)" + regexp.QuoteMeta(value))}
}
