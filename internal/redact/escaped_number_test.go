package redact

import (
	"strings"
	"testing"
)

// A number with its separators escaped has the placeholder of the number.
func TestEscapedNumber_Hidden(t *testing.T) {
	for _, c := range []struct{ plain, text, gone string }{
		{"(212) 736-5000", "<td>212&nbsp;736&nbsp;5000</td>", "5000"},
		{"(212) 736-5000", "<p>Call us: (212)&nbsp;736-5000</p>", "5000"},
		{"(212) 736-5000", "GET /lead?phone=%28212%29%20736-5000&x=1", "5000"},
		{"(212) 736-5000", "GET /lead?name=x&phone=(212)%20736-5000", "5000"},
		{"(212) 736-5000", "phone=212%2D736%2D5000", "5000"},
		{"(212) 736-5000", `{"t":"212\u0020736\u00205000"}`, "5000"},
		{"(212) 736-5000", `"(212)\t736-5000"`, "5000"},
		{"(212) 736-5000", "name=x&phone=%28212%29+736-5000&z=1", "5000"},
		{"(212) 736-5000", "name=x&phone=%2B1+212+736+5000&z=1", "5000"},
		{"+45 30 12 34 56", "name=x&phone=%2B45+30+12+34+56&z=1", "12+34"},
		{"aadhaar 2345 6789 0124", "GET /kyc?aadhaar=2345%206789%200124", "0124"},
		{"aadhaar 2345 6789 0124", "<b>Aadhaar</b>: 2345&nbsp;6789&nbsp;0124", "0124"},
		{"card 4539 5787 6362 1486", "card=4539%205787%206362%201486", "1486"},
		{"IBAN GB29 NWBK 6016 1331 9268 19", `iban GB29\u0020NWBK\u00206016\u00201331\u00209268\u002019`, "9268"},
		{"ssn: 219-09-9999", "SSN 219%2D09%2D9999", "9999"},
		{"phone (020) 7946 0958", "phone (020)&nbsp;7946&nbsp;0958", "0958"},
		{"00:50:56:B9:1C:7E", "mac=00%3A50%3A56%3AB9%3A1C%3A7E", "1C%3A7E"},
		{"0:50:56:b9:1c:7e", "mac=0%3A50%3A56%3Ab9%3A1c%3A7e", "56%3Ab9"},
	} {
		alone, _ := newTestEngine(t)
		if out := hidden(t, alone, c.text); strings.Contains(out, c.gone) {
			t.Errorf("%q was sent as %q", c.text, out)
		}
		e, _ := newTestEngine(t)
		plain := digitsAfterLabel(hidden(t, e, c.plain))
		out := hidden(t, e, c.text)
		if strings.Contains(out, c.gone) || c.gone != "56%3Ab9" && !strings.Contains(viewDigits(out), plain) {
			t.Errorf("%q was sent as %q, and written plainly with the digits %s", c.text, out, plain)
		}
	}
}

func digitsAfterLabel(s string) string {
	d := stripNonDigits(strings.TrimPrefix(s, "IBAN GB"))
	return d[max(0, len(d)-6):]
}

func viewDigits(s string) string {
	if view, _, ok := unescapedView(s); ok {
		s = view
	}
	return stripNonDigits(s)
}

// A placeholder is restored however its separators or "+" are escaped, also
// by a model that saw it written plainly.
func TestEscapedNumber_Restored(t *testing.T) {
	for _, form := range []string{"name=x&phone=%s&z=1", `{"p":"%s"}`, "curl -d phone=%s https://203.0.113.9/"} {
		for _, plus := range []string{"%2B", "%2b", "%252B", `\u002b`, `\x2b`, `\\u002b`} {
			for _, number := range []string{"4530123456", "14157322671", "919845012345"} {
				text := strings.Replace(form, "%s", plus+number, 1)
				e, _ := newTestEngine(t)
				if out := hidden(t, e, text); strings.Contains(out, number) {
					t.Errorf("%q was sent as %q", text, out)
				}
				e, _ = newTestEngine(t)
				sent := hidden(t, e, "phone +"+number)
				written := strings.Replace(form, "%s", strings.Replace(strings.TrimPrefix(sent, "phone "), "+", plus, 1), 1)
				if back := e.Detokenize(written); back != text {
					t.Errorf("%q, written by a model, came back as %q", written, back)
				}
			}
		}
	}
	e, _ := newTestEngine(t)
	area, rest, _ := strings.Cut(strings.TrimPrefix(hidden(t, e, "phone 212-736-5000"), "phone "), "-")
	for written, want := range map[string]string{
		"p=%28" + area + "%29%20" + rest:                                  "p=%28212%29%20736-5000",
		"(" + area + ")&nbsp;" + rest:                                     "(212)&nbsp;736-5000",
		"p=" + area + "+" + rest:                                          "p=" + area + "+" + rest, // not a form's
		"p=%2B1+" + area + "+" + strings.ReplaceAll(rest, "-", "+") + "&": "p=%2B1+212+736+5000&",
	} {
		if back := e.Detokenize(written); back != want {
			t.Errorf("%q came back as %q, want %q", written, back, want)
		}
	}
	// A cut in an answer that is still arriving is not inside it.
	whole := []byte("(" + area + ")&nbsp;" + rest + " is it")
	for n := 2; n < len(whole)-7; n++ {
		if at := e.KeepWholeSpans(whole, n); at > 1 {
			t.Errorf("cut at %d of %q", at, whole)
		}
	}
}

// A number stored by v1.0.0 as it was written here keeps its placeholder.
func TestEscapedNumber_StoredByV100(t *testing.T) {
	e, store := newTestEngine(t)
	token, err := store.GetOrCreateToken("212%2D736%2D5000", "phone")
	if err != nil {
		t.Fatal(err)
	}
	if out := hidden(t, e, "phone=212%2D736%2D5000"); out != "phone="+token {
		t.Errorf("sent as %q, was %q", out, token)
	}
}

func TestEncodedDots(t *testing.T) {
	for _, text := range []string{
		"to=https%3A%2F%2Fportal%2Eacmebank%2Ecom%2Fx", `"\u0040acmebank\u002ecom"`, `host=acmebank\x2ecom`, "x=%40acmebank%252Ecom", "jane%2Eroe%40acmebank%2Ecom", "jane.roe%2Bx@acmebank.com", "to=jane%252Eroe%2540acmebank%252Ecom",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, "acmebank") || strings.Contains(out, "roe") {
			t.Errorf("%q was sent as %q", text, out)
		}
		e, _ = newTestEngine(t)
		plain := hidden(t, e, "acmebank.com")
		if out := hidden(t, e, text); !strings.Contains(out, plain[:strings.IndexByte(plain, '.')]) {
			t.Errorf("%q was sent as %q, the domain alone as %q", text, out, plain)
		}
		e, _ = newTestEngine(t)
		hidden(t, e, "mail jane.roe@acmebank.com")
		if out := hidden(t, e, text); strings.Contains(out, "acmebank") || strings.Contains(out, "roe") {
			t.Errorf("%q was sent as %q after the address", text, out)
		}
	}
	unchanged(t, "path%2Fmain%2Ejs", "100%2E5", `a\u002eb`, "v=1%2E2%2E3")
}
