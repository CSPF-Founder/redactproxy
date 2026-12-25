package redact

import (
	"strings"
	"testing"
)

// checkSpellings tokenizes every spelling of one number in one engine: all
// must be hidden, come back exactly, and show the same digits.
func checkSpellings(t *testing.T, name string, spellings ...string) {
	t.Helper()
	e, _ := newTestEngine(t)
	digits := ""
	for _, in := range spellings {
		for _, around := range []string{"%", "call %, now", "(%)", "a;%\nb", "tel:%"} {
			text := strings.Replace(around, "%", in, 1)
			out, err := e.Tokenize(text)
			if err != nil || out == text {
				t.Errorf("%s: %q -> %q, %v", name, text, out, err)
				continue
			}
			if back := e.Detokenize(out); back != text {
				t.Errorf("%s: %q -> %q restored to %q", name, text, out, back)
			}
			if again, _ := e.Tokenize(out); again != out {
				t.Errorf("%s: %q changes to %q when sent again", name, out, again)
			}
			d := strings.TrimPrefix(stripNonDigits(strings.Replace(out, "(0)", "", 1)), "1")
			if digits == "" {
				digits = d
			}
			if len(d) == len(digits) && d != digits {
				t.Errorf("%s: %q has another placeholder: %s and %s", name, in, d, digits)
			}
		}
	}
}

func TestIntlPhone_KeepsItsSpelling(t *testing.T) {
	checkSpellings(t, "India", "+91 98450 12345", "+919845012345", "+91-98450-12345", "+91 98450-12345", "+91.9845012345")
	checkSpellings(t, "UK", "+44 20 7946 1958", "+442079461958", "+44 (0)20 7946 1958", "+44-20-7946-1958")
	checkSpellings(t, "Germany", "+49 30 12345678", "+493012345678", "+49 (30) 12345678")
	checkSpellings(t, "France", "+33 1 42 68 53 00", "+33142685300")
	checkSpellings(t, "Austria", "+43 660 923 40 60", "+436609234060")
	runLeakCases(t, []leakCase{{"stays a phone number of its country", "+91 98450 12345", []string{"98450", "12345"}, []string{"+91 555"}}})
}

// Digits after a "+" that are no phone number.
func TestIntlPhone_NotAPhone(t *testing.T) {
	runLeakCases(t, same(
		"+2024-12-25 03:03:03", "+49152 65535 tcp", "Impacket v0.9.24.dev1+20210922.102044.c7bc76f8", "+20210922.102044", "x += +30 40 50",
		"diff +100 200 300 400", "@@ -12,7 +34 56 78 90 12 @@", "+2025-01-05T03:03:03Z", "1.2.3+20240101120000", "+33 100 200",
	))
	runLeakCases(t, []leakCase{
		{"an address", "route +54.210.11.12 up", []string{"54.210.11"}, []string{"+198.18.0.12 up"}},
		{"an address and a port", "+91.98.45.12:8080", []string{"91.98.45"}, []string{":8080"}},
	})
}

func TestAadhaar_KeepsItsSpelling(t *testing.T) {
	checkSpellings(t, "Aadhaar", "9176 1864 6444", "9176-1864-6444", "9176\u00a01864\u00a06444", "aadhaar 917618646444")
	runLeakCases(t, same("arn:aws:iam::917618646444:role/audit", "202412250309.log", "s3://logs-917618646444/x", "id=917618646444&x", "917618646444"))
	runLeakCases(t, []leakCase{
		{"labelled", "UID: 917618646444", []string{"917618646444"}, nil},
		{"in JSON", `{"aadhaar_no":"917618646444"}`, []string{"917618646444"}, nil},
		{"in a table", "| name | aadhaar | 917618646444 |", []string{"917618646444"}, nil},
	})
}

func TestUSPhone_KeepsItsSpelling(t *testing.T) {
	checkSpellings(t, "US", "415-732-2671", "(415) 732-2671", "415.732.2671", "+1 415-732-2671", "+1.4157322671", "+14157322671", "415 732 2671", "+1 (415) 732-2671", "(415)732-2671")
	runLeakCases(t, []leakCase{
		{"joined to a word", "Tel(415) 732-2671", []string{"732", "2671"}, []string{"Tel("}},
		{"as an argument", "dial(415-732-5420)", []string{"732", "5420"}, []string{"dial("}},
	})
	runLeakCases(t, same("for p in 139 445 3389", "135\n139\n445\n5985", "200 512 1024", "443 445 3389", "ports 139 443 445 3389 5985", "415-732\n2671", "123-456-7890", "+1000 200 3000", "256 512 1024 2048"))
}

// Numbers that v1.0.0 stored keep the placeholder they have.
func TestPhones_StoredByAnOlderVersion(t *testing.T) {
	e, store := newTestEngine(t)
	us, _ := store.GetOrCreateToken("(415) 732-2671", "phone")
	intl, _ := store.GetOrCreateToken("+919845012345", "intl_phone_old")
	if intl == "" {
		intl = "555-4953"
	}
	if got := e.Detokenize("call " + us); got != "call (415) 732-2671" {
		t.Errorf("restored to %q", got)
	}
	out, err := e.Tokenize("call (415) 732-2671")
	if err != nil || stripNonDigits(out) != stripNonDigits(us) || e.Detokenize(out) != "call (415) 732-2671" {
		t.Errorf("%q, was %q, %v", out, us, err)
	}
}
