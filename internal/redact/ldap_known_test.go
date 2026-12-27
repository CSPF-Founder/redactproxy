package redact

import (
	"regexp"
	"strings"
	"testing"
)

// A name known as something else than a domain has another placeholder than
// "tok<hex>" as a component of an LDAP name, and only that one is restored
// in capitals.
func TestLDAPNames_KnownName(t *testing.T) {
	endings := strings.Fields("INTRA ADS LOC PRIV PRIVATE PROD DOM HOME LAB TEST DOMAIN OFFICE LOCAL CORP LAN INTERNAL NET COM")
	const login, host = `-u 'BRIGHTMOOR\ttomas'`, "dc01.brightmoor."
	domainToken := regexp.MustCompile(`(?i)DC=tok[0-9a-f]{16}`)
	for _, ending := range endings {
		for known, before := range map[string][]string{
			"windows domain": {login}, "domain": {host + strings.ToLower(ending)}, "both": {login, host + strings.ToLower(ending)}, "nothing": nil,
		} {
			for _, name := range []string{"BRIGHTMOOR", "brightmoor", "Brightmoor", "BrightMoor"} {
				for _, end := range []string{ending, strings.ToLower(ending)} {
					for _, form := range []string{"CN=Users,DC=%n,DC=%e", `-b "DC=%n,DC=%e"`, "DC=AD,DC=%n,DC=%e", "DC=%e, DC=%n", "dc=%n,dc=%e", `{"dn":"CN=x\\,DC=%n\\,DC=%e"}`} {
						e, _ := newTestEngine(t)
						for _, text := range before {
							if _, err := e.Tokenize(text); err != nil {
								t.Fatal(err)
							}
						}
						in := strings.NewReplacer("%n", name, "%e", end).Replace(form)
						out, err := e.Tokenize(in)
						if err != nil {
							t.Fatal(err)
						}
						if (known == "windows domain" || known == "both") && strings.Contains(strings.ToLower(out), "brightmoor") {
							t.Errorf("known as %s: %q sent as %q", known, in, out)
						}
						want := in
						if domainToken.MatchString(out) && name != strings.ToUpper(name) {
							want = strings.ReplaceAll(in, name, "brightmoor") // a domain comes back in small letters
						}
						if back := e.Detokenize(out); back != want {
							t.Errorf("known as %s: %q sent as %q, restored as %q", known, in, out, back)
						}
					}
				}
			}
		}
	}
}

// The same for a block entry, which can also be a part of the name, and for a
// name at a provider.
func TestLDAPNames_OtherPlaceholders(t *testing.T) {
	for _, entry := range []string{"brightmoor", "bright", "moor", "tmo", "users", "brightmoor.intra", "intra"} {
		for _, label := range []string{"", "company"} {
			for _, in := range []string{
				"CN=Users,DC=BRIGHTMOOR,DC=INTRA", "CN=Users,DC=Brightmoor,DC=intra", "DC=BRIGHTMOOR,DC=COM", "DC=AD,DC=BRIGHTMOOR,DC=LOCAL",
				"DC=COM, DC=BRIGHTMOOR", "DC=INTRA, DC=BRIGHTMOOR", `DC=BRIGHTMOOR\,DC=INTRA`, "DC=BRIGHTMOOR,DC=ORG",
			} {
				e, _ := newTestEngine(t)
				e.SetDetectors(append(DefaultDetectors(), NewLabelledBlockDetector([]*regexp.Regexp{regexp.MustCompile("(?i)" + regexp.QuoteMeta(entry))}, []string{label})))
				e.Tokenize("jane@brightmoor.com on brightmoor.onmicrosoft.com")
				out, err := e.Tokenize(in)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(strings.ToLower(out), entry) && entry != "users" {
					t.Errorf("entry %q: %q sent as %q", entry, in, out)
				}
				if back := e.Detokenize(out); !strings.EqualFold(back, in) || in == strings.ToUpper(in) && back != in {
					t.Errorf("entry %q %q: %q sent as %q, restored as %q", entry, label, in, out, back)
				}
			}
		}
	}
}
