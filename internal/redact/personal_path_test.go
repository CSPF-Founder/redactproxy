package redact

import (
	"regexp"
	"strings"
	"testing"
)

// The address of a person in the path of their OneDrive.
func TestPersonalPath(t *testing.T) {
	const host = "https://acmebank-my.sharepoint.com"
	for _, link := range []string{
		host + "/personal/jane_roe_acmebank_com/Documents", host + "/personal/jane_roe_acmebank_com", host + "/personal/jroe_acmebank_co_uk/_layouts/15/onedrive.aspx",
		host + "/:w:/g/personal/jane_roe_acmebank_com/EaBcD123?e=x", "acmebank-my.sharepoint.com/personal/Jane_Roe_AcmeBank_com/", host + ":443/personal/jane_acme-bank_com/x",
		host + "/my?id=%2Fpersonal%2Fjane%5Froe%5Facmebank%5Fcom%2FDocuments%2Fa%2Epdf", `{"u":"https:\/\/acmebank-my.sharepoint.com\/personal\/jane_roe_acmebank_com\/Documents"}`,
		`\\acmebank-my.sharepoint.com@SSL\DavWWWRoot\personal\jane_roe_acmebank_com\Documents`, host + "/personal/jane__acmebank_com/x", host + "/personal/x_jane_acmebank_onmicrosoft_com/x",
		"see (" + host + "/personal/jane_roe_acmebank_com).", `"` + host + `/personal/jane_roe_acmebank_com"`,
	} {
		for _, before := range []string{"", "jane.roe@acmebank.com and jane@acme-bank.com\n", "jroe@acmebank.co.uk\n"} {
			e, _ := newTestEngine(t)
			in := before + link
			sent, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			low := strings.ToLower(sent)
			for _, bad := range []string{"jane", "roe", "acmebank_", "acmebank%5f", "acme-bank_"} {
				if strings.Contains(low, bad) {
					t.Errorf("%q was sent as %q", in, sent)
				}
			}
			if !strings.Contains(low, "personal") {
				t.Errorf("%q lost its path: %q", in, sent)
			}
			if back := e.Detokenize(sent); back != in {
				t.Errorf("%q came back as %q", in, back)
			}
			if again, _ := e.Tokenize(sent); again != sent {
				t.Errorf("%q was sent the second time as %q", sent, again)
			}
		}
	}
}

// Once it is known it has the same placeholder without the link, in either
// order.
func TestPersonalPath_KnownElsewhere(t *testing.T) {
	const id = "jane_roe_acmebank_com"
	link := "https://acmebank-my.sharepoint.com/personal/" + id + "/Documents"
	for _, other := range []string{"the site of " + id + " is open", `"ServerRelativeUrl":"/personal/` + id + `/Documents"`, "`" + id + "`"} {
		for _, in := range []string{link + "\n" + other, other + "\n" + link} {
			if sent, back := sendOnce(t, in); strings.Contains(sent, "acmebank_com") || back != in {
				t.Errorf("%q was sent as %q, back as %q", in, sent, back)
			}
		}
		e, store := newTestEngine(t)
		if sent, _ := e.Tokenize(other); sent != other {
			t.Errorf("%q was sent as %q with nothing known", other, sent)
		}
		_, _ = e.Tokenize(link)
		token, _ := store.LookupToken(id)
		if sent, _ := e.Tokenize(other); token == "" || sent != strings.ReplaceAll(other, id, token) {
			t.Errorf("%q was sent later as %q, the placeholder is %q", other, sent, token)
		}
	}
}

func TestPersonalPath_LeftAlone(t *testing.T) {
	for _, in := range []string{
		"jane_roe", "/home/jane_roe/x", "user_name_id = get_user_name()", "https://acmebank.sharepoint.com/sites/team_site_name/x", "https://acmebank-my.sharepoint.com/personal/jane_roe/x",
		"https://git.acmebank.com/personal/my_first_app/x", "/personal/my_test_com/x", "https://x-my.sharepoint.com/a and /personal/jane_roe_acmebank_com", "https://acmebank-my.sharepoint.com/personal/jane_doe_example_com/x",
		"https://notsharepoint.com/personal/jane_roe_acmebank_com",
	} {
		e, _ := newTestEngine(t)
		sent, _ := e.Tokenize(in)
		for w := range strings.FieldsFuncSeq(in, func(r rune) bool { return strings.ContainsRune(" /()", r) }) {
			if strings.Contains(w, "_") && !strings.Contains(sent, w) {
				t.Errorf("%q was sent as %q", in, sent)
			}
		}
		if back := e.Detokenize(sent); back != in {
			t.Errorf("%q came back as %q", in, back)
		}
	}
}

func TestPersonalPath_Allowed(t *testing.T) {
	e, _ := newTestEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`(?i)^acmebank\.com$`)})
	in := "https://acmebank-my.sharepoint.com/personal/jane_roe_acmebank_com/x"
	if sent, _ := e.Tokenize(in); !strings.Contains(sent, "jane_roe_acmebank_com") {
		t.Errorf("sent as %q with the domain allowed", sent)
	}
}

// Without the host, as SharePoint's own output has it, once the domain at
// the end is known.
func TestPersonalPath_KnownDomain(t *testing.T) {
	for _, path := range []string{
		`"ServerRelativeUrl":"/personal/tina_falk_globexco_com/Documents"`, "/personal/tina_falk_globexco_com", "id=%2Fpersonal%2Ftina_falk_globexco_com%2FDocuments", "id=%2Fpersonal%2Ftina%5Ffalk%5Fglobexco%5Fcom",
		`\\files\personal\tina_falk_globexco_com\x`, `{"u":"\/personal\/tina_falk_globexco_com\/x"}`,
	} {
		for _, known := range []string{"vpn.globexco.com", "bob@globexco.com"} {
			for _, in := range []string{known + "\n" + path, path + "\n" + known} {
				if sent, back := sendOnce(t, in); strings.Contains(sent, "falk") || strings.Contains(sent, "globexco") || back != in {
					t.Errorf("%q was sent as %q, back as %q", in, sent, back)
				}
			}
			e, _ := newTestEngine(t)
			if sent, _ := e.Tokenize(path); sent != path {
				t.Errorf("%q was sent as %q with the domain unknown", path, sent)
			}
			_, _ = e.Tokenize(known)
			if sent, _ := e.Tokenize(path); strings.Contains(sent, "falk") || e.Detokenize(sent) != path {
				t.Errorf("%q was sent later as %q", path, sent)
			}
			e.SetAllowPatterns(allowed("globexco.com"))
			if sent, _ := e.Tokenize(path); sent != path {
				t.Errorf("%q was sent as %q with the domain allowed", path, sent)
			}
		}
	}
	for _, in := range []string{"vpn.globexco.com and tina_falk_globexco_com", "vpn.globexco.com /src/tina_falk_globexco_com/x", "vpn.globexco.com /personal/my_other_com/x"} {
		if sent, _ := sendOnce(t, in); !strings.HasSuffix(sent, in[strings.Index(in, " "):]) {
			t.Errorf("%q was sent as %q", in, sent)
		}
	}
}
