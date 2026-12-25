package rules_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A blocked name is found as a URL, a page or JSON writes it, and comes
// back the same.
func TestBlockedName_Encoded(t *testing.T) {
	cfg := &rules.Config{Block: []rules.Entry{{Value: "Müller GmbH"}, {Value: "Acme Bank"}, {Value: "Société Générale"}, {Value: "AT&T Labs"}, {Value: "Ørsted"}, {Value: "三井住友"}, {Value: "Straße"}}}
	compiled, err := cfg.Compile()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"M%C3%BCller%20GmbH", "x?q=M%C3%BCller+GmbH", "m%c3%bcller gmbh", "M%25C3%25BCller%2520GmbH", "M&#252;ller GmbH", "M&#xFC;ller GmbH", "M&uuml;ller&nbsp;GmbH", `M\u00fcller GmbH`, `M\\u00FCller GmbH`, "Mu\u0308ller GmbH", "MÜLLER GMBH", "M%C3%9CLLER GMBH", "M&Uuml;LLER GmbH",
		"Acme%20Bank", "acme+bank", "Soci%C3%A9t%C3%A9%20G%C3%A9n%C3%A9rale", "Soci&eacute;t&eacute; G&eacute;n&eacute;rale", "AT%26T%20Labs", "AT&amp;T Labs", "%C3%98rsted", "&Oslash;rsted", "%E4%B8%89%E4%BA%95%E4%BD%8F%E5%8F%8B", `\u4e09\u4e95\u4f4f\u53cb`, "Stra%C3%9Fe", "Stra&szlig;e",
	} {
		store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
		if err != nil {
			t.Fatal(err)
		}
		e := redact.New(store, append(redact.DefaultDetectors(), redact.NewBlockDetector(compiled.Block))...)
		in := "see " + text + " now"
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.TrimPrefix(out, "see x?q="), tokenstore.TokenCustomBlockPrefix) || !strings.HasSuffix(out, " now") || strings.Count(out, " ") != 2 {
			t.Errorf("%q was sent as %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q came back as %q", in, back)
		}
		store.Close()
	}
}
