package redact

import (
	"regexp"
	"strings"
	"testing"
)

// blockedHexRe is the part of a placeholder that differs from run to run.
var blockedHexRe = regexp.MustCompile(`[0-9a-f]{12,}`)

func backstopEngine(t *testing.T) *Engine {
	return New(openStoreWith(t), append([]Detector{NewDomainBackstop(map[string]bool{"acmebank.com": true})}, DefaultDetectors()...)...)
}

// A --domain value in another host is replaced also where the client's name
// in it is known by itself, as a Windows domain, at a provider or as both.
func TestDomainBackstop_KnownName(t *testing.T) {
	login, tenant := `-u 'ACMEBANK\jroe'`, `jane@acmebank.com on acmebank.onmicrosoft.com`
	for _, before := range [][]string{{login}, {tenant}, {login, tenant}, {tenant, login}, {tenant, `-u 'AcmeBank\jroe'`}} {
		for _, text := range []string{
			`dig www.acmebank.com.edgekey.net`,
			`dig www.acmebank.com.edgekey.net; net user ACMEBANK\maria`,
			`acmebank-com.mail.protection.outlook.com for ACMEBANK\maria`,
		} {
			first := ""
			for range 12 { // the order of the known values must not matter
				e := backstopEngine(t)
				for _, b := range before {
					if _, err := e.Tokenize(b); err != nil {
						t.Fatal(err)
					}
				}
				sent, err := e.Tokenize(text)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(strings.ToLower(sent), "acmebank") || !strings.Contains(text, "outlook") && !strings.Contains(sent, `www.tok`) {
					t.Fatalf("after %q: %q sent as %q", before, text, sent)
				}
				if back := e.Detokenize(sent); back != text {
					t.Fatalf("%q came back as %q", text, back)
				}
				shape := blockedHexRe.ReplaceAllString(sent, "<hex>")
				if first == "" {
					first = shape
				}
				if shape != first {
					t.Fatalf("after %q: %q sent as %q and as %q", before, text, first, shape)
				}
			}
		}
	}
}

// A password with the --domain value in it is replaced whole all the same.
func TestDomainBackstop_InPassword(t *testing.T) {
	for _, before := range []string{`-u 'ACMEBANK\jroe'`, `on acmebank.onmicrosoft.com`} {
		e := backstopEngine(t)
		for _, text := range []string{before, `password: Zorb77!acmebank.com.x9`, `then Zorb77!acmebank.com.x9 again`} {
			sent, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(sent, "Zorb77") || strings.Contains(sent, "x9") || e.Detokenize(sent) != text {
				t.Errorf("%q sent as %q", text, sent)
			}
		}
	}
}

// A name that is known as a Windows domain and at a provider proves a login,
// and is found next to a dash, whatever its letter case.
func TestKnownName_OfBothKinds(t *testing.T) {
	for range 12 {
		e := backstopEngine(t)
		for _, text := range []string{`-u 'ACmeBANK\jroe'`, `mail jane@acmebank.com on acmebank.onmicrosoft.com`} {
			if _, err := e.Tokenize(text); err != nil {
				t.Fatal(err)
			}
		}
		for _, text := range []string{`owner ACMEBANK\harbor.lane x`, `by harbor.lane`, `host acmebank-vpn01`} {
			sent, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(sent), "acmebank") || strings.Contains(sent, "harbor.lane") || e.Detokenize(sent) != text {
				t.Fatalf("%q sent as %q", text, sent)
			}
		}
	}
}
