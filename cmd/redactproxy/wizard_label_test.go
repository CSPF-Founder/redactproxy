package main

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

// The customer's names say client in their placeholder, in both forms. A
// name the label would give away has none.
func TestWizard_LabelsClientNames(t *testing.T) {
	l := newLabelTest(t)
	out := wizardRun(t, l, "Acme Bank\nZorblax\nClient Services Ltd\n\nacmebank.com\n\ny\ny\n")
	for _, want := range []string{
		"For people's names, addresses or other private text, run:",
		`redactproxy rules block --engagement label-test --data-dir ` + l.dataDir + ` --label name "Maria Quill"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("not printed: %s", want)
		}
	}
	got := map[string]string{}
	for _, e := range l.config().Block {
		got[e.Value] = e.Label
	}
	for value, label := range map[string]string{"Acme Bank": "client", "AcmeBank": "client", "Zorblax": "client", "Client Services Ltd": "", "acmebank.com": ""} {
		if g, ok := got[value]; !ok || g != label {
			t.Errorf("%q has the label %q (in the list: %v), not %q", value, g, ok, label)
		}
	}
	if sent, _ := l.request("Acme Bank, AcmeBank"); strings.Count(sent, "tok-blocked-client-") != 2 {
		t.Errorf("sent as %q", sent)
	}
}

func wizardRun(t *testing.T, l labelTest, answers string) string {
	t.Helper()
	out, err := wizardIn(t, t.TempDir(), answers, "--engagement", "label-test", "--data-dir", l.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A second run leaves the entries of an earlier version as they are.
func TestWizard_KeepsOldEntries(t *testing.T) {
	l := newLabelTest(t)
	path, err := rulesPathFor(l.dataDir, "label-test")
	if err != nil {
		t.Fatal(err)
	}
	old := &rules.Config{Block: []rules.Entry{{Value: "Acme Bank", Note: "wizard 2026-09-05, customer name"}, {Value: "acmebank.com", IsDomain: true}}}
	if err := old.Save(path); err != nil {
		t.Fatal(err)
	}
	wizardRun(t, l, "acme bank\nZorblax\n\n\n")
	block := l.config().Block
	if len(block) < 3 || block[0] != old.Block[0] || block[1] != old.Block[1] {
		t.Errorf("%+v", block)
	}
	for _, e := range block[2:] {
		if e.Label != "client" {
			t.Errorf("%+v", e)
		}
	}
}
