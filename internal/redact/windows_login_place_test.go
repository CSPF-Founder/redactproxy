package redact

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A login known by its form alone is hidden where it stands. Its parts are
// looked for elsewhere only once something shows that it is one.
func TestWindowsLogin_InPlace(t *testing.T) {
	for _, text := range []string{`ACMEBANK\jdoe was added`, `ACMEBANK\john.smith logged on to WS01`, `access for ACMEBANK\svc_backup, ACMEBANK\JaneRoe`, `acmebank.com\jdoe logged on`, `XYZ\jdoe logged on`, `ACMEBANK\mark`} {
		e, _ := newTestEngine(t)
		out := strings.ToLower(hidden(t, e, text))
		for _, name := range []string{"acmebank", "xyz", "jdoe", "smith", "svc_backup", "janeroe", "mark"} {
			if strings.Contains(out, name) {
				t.Errorf("%q was sent as %q", text, out)
			}
		}
		for _, other := range []string{"jdoe and john.smith", "the ACMEBANK project", "svc_backup", `C:\Users\jdoe`} {
			if out := hidden(t, e, other); out != other {
				t.Errorf("after %q, %q was sent as %q", text, other, out)
			}
		}
	}
	for name, proof := range map[string]string{
		"result line": `[+] ACMEBANK\jdoe:Harbor!Lamp42`, "label": `User: ACMEBANK\jdoe`, "whoami": "$ whoami\nACMEBANK\\jdoe", "hash": `ACMEBANK\jdoe:1104:8846f7eaee8fb117ad06bdd830b7586c`, "password": `ACMEBANK\jdoe:Harbor!Lamp42`,
	} {
		e, _ := newTestEngine(t)
		before := hidden(t, e, `ACMEBANK\jdoe was added`)
		p := e.NewPass()
		if _, err := p.Tokenize("ask jdoe"); err != nil {
			t.Fatal(err)
		}
		hidden(t, e, proof)
		if !p.Stale() {
			t.Errorf("%s: earlier text is not read again", name)
		}
		dom, user, _ := strings.Cut(strings.TrimSuffix(before, " was added"), `\`)
		if out := hidden(t, e, `jdoe of ACMEBANK`); out != user+" of "+dom {
			t.Errorf("%s: sent as %q, before as %q", name, out, before)
		}
		if out := hidden(t, e, `ACMEBANK\jdoe was added`); out != before {
			t.Errorf("%s: %q became %q", name, before, out)
		}
	}
	// Another user of a domain that is known, also if it stood earlier.
	e, _ := newTestEngine(t)
	hidden(t, e, `ACMEBANK\mkumar was added`)
	hidden(t, e, `[+] ACMEBANK\jdoe:Harbor!Lamp42`)
	hidden(t, e, `ACMEBANK\mkumar was added`)
	if out := hidden(t, e, "ask mkumar"); strings.Contains(out, "mkumar") {
		t.Errorf("sent as %q", out)
	}
	e, _ = newTestEngine(t)
	e.SetDetectors(append(DefaultDetectors(), NewBlockDetector(literalAnywhere("acmebank"))))
	hidden(t, e, `ACMEBANK\mkumar was added`)
	if out := hidden(t, e, "ask mkumar"); strings.Contains(out, "mkumar") {
		t.Errorf("of a blocked domain: sent as %q", out)
	}
}

func TestWindowsLogin_NoLogins(t *testing.T) {
	unchanged(t,
		`PCI\VEN_15AD&DEV_07B0&SUBSYS_07B015AD`, `"ACPI\PNP0A08"`, `USB\VID_046D&PID_C52B`, `DISPLAY\DELA0B1`, `HID\VID_046D`, `MONITOR\GSM5B7F`, `SWD\PRINTENUM`, `HDAUDIO\FUNC_01`, `STORAGE\Volume`, `BTHENUM\DEV_001122`,
		`ACMEBUS\VEN_1234`, `\csname languagename ABBR\endcsname`, `\expandafter\def\csname foo\endcsname{x}`, `ONE\or TWO\or`, `PUBLIC\Hnewline`, `TBL-\TableNo`, `\textbf{ABBR}\ABBR\relax`, `\hbox{XVI\foo}`,
		`SQLSERVER\MSSQLSERVER`, `DESKTOP\SQLEXPRESS2019`, `WS01\SQLEXPRESS`, `NETBIOS\TCPIP`, `GCP\service-account`, `AZURE\armclient`, `SDK\lib`, `JDK\jre`, `VCPKG\installed`, `CMD\ipconfig`, `GET\users`, `SHADERS\postprocess`,
		`FONTS\segoeui`, `ASSERT\assertEquals`, `TOOLS\nmap`, `AWS\cdk`, `SRC\utils`, `BUILD\output`,
	)
}

// A name known by the form of a login that turns out to be a password.
func TestWindowsLogin_FormThenPassword(t *testing.T) {
	for _, proof := range []string{"password: Winter2024x", "[+] ACMEBANK\\bob:Winter2024x", "Authorization: Bearer Winter2024x"} {
		dir := t.TempDir()
		store := openStore(t, dir)
		e := New(store, DefaultDetectors()...)
		first := hidden(t, e, `logged on as ACMEBANK\Winter2024x today`)
		hidden(t, e, proof)
		for range 2 {
			if out := hidden(t, e, "try Winter2024x on the other box"); proof[0] != 'A' && strings.Contains(out, "Winter2024x") {
				t.Errorf("after %q: sent as %q", proof, out)
			}
			if out := hidden(t, e, `logged on as ACMEBANK\Winter2024x today`); out != first {
				t.Errorf("after %q: %q became %q", proof, first, out)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store = openStore(t, dir)
			e = New(store, DefaultDetectors()...)
		}
		_ = store.Close()
	}
}

func openStore(t *testing.T, dir string) *tokenstore.Store {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// tokens remove on a name, while the proxy runs.
func TestWindowsLogin_NameRemoved(t *testing.T) {
	e, store := newTestEngine(t)
	hidden(t, e, `logged on as ACMEBANK\jdoe today`)
	if ok, err := store.Delete("jdoe"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for _, text := range []string{`User: ACMEBANK\bsmith`, `logged on as ACMEBANK\jdoe today`, `User: ACMEBANK\jdoe`} {
		if out := hidden(t, e, text); strings.Contains(out, "jdoe") || strings.Contains(out, "bsmith") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

// All of one request, with the proof in the middle.
func TestWindowsLogin_ProofInOneRequest(t *testing.T) {
	e, _ := newTestEngine(t)
	texts := []string{`logged on as ACMEBANK\jdoe today`, `User: ACMEBANK\bsmith`, `then jdoe opened the share`}
	var out []string
	for range MaxPasses {
		p := e.NewPass()
		out = nil
		for _, text := range texts {
			s, err := p.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if !p.Stale() {
			break
		}
	}
	if all := strings.Join(out, "\n"); strings.Contains(all, "jdoe") {
		t.Errorf("sent as %q", all)
	}
}
