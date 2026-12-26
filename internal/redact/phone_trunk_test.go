package redact

import (
	"strings"
	"testing"
)

// A number written with the zero that is dialled only inside its country is
// the same number, and has the same placeholder.
func TestIntlPhone_WithTheZeroDialledAtHome(t *testing.T) {
	checkTrunk := func(name string, spellings ...string) {
		t.Helper()
		e, _ := newTestEngine(t)
		digits := ""
		for _, in := range spellings {
			for _, around := range []string{"%", "call %, now", "(%)", "Phone:%Email: x", "Tel%\n", "7:%", "a.txt:%x"} {
				text := strings.Replace(around, "%", in, 1)
				out, err := e.Tokenize(text)
				if err != nil {
					t.Fatal(err)
				}
				i := strings.IndexByte(out, '+')
				if out == text || i < 0 {
					t.Errorf("%s: %q -> %q", name, text, out)
					continue
				}
				if back := e.Detokenize(out); back != text {
					t.Errorf("%s: %q -> %q restored to %q", name, text, out, back)
				}
				if again, _ := e.Tokenize(out); again != out {
					t.Errorf("%s: %q changes to %q when sent again", name, out, again)
				}
				d := stripNonDigits(out[i:])
				d = d[strings.Index(d, "555"):]
				if digits == "" {
					digits = d
				}
				if d != digits {
					t.Errorf("%s: %q has another placeholder: %s and %s", name, in, d, digits)
				}
			}
		}
	}
	checkTrunk("India, a city", "+91-022-23456789", "+91 22 2345 6789", "+910222345 6789", "+91 (022) 2345 6789", "+91 (0)22 23456789")
	checkTrunk("India, a town", "+91-0484-2345678", "+91 484 2345678")
	checkTrunk("India, mobile", "+91 09845012345", "+91 98450 12345", "+91-098450-12345")
	checkTrunk("UK", "+44 07911 123456", "+44 7911 123456", "+4407911123456")
	checkTrunk("France", "+33 06 12 34 56 78", "+33 6 12 34 56 78", "+330612345678")
	checkTrunk("Australia", "+61 0412 345 678", "+61 412 345 678")
	checkTrunk("Emirates", "+971 050 123 4567", "+971 50 123 4567")
	checkTrunk("Germany", "+49 030 12345678", "+49 30 12345678")
	checkTrunk("Mexico", "+52 1 55 1234 5678", "+52 55 1234 5678", "+5215512345678", "+52 01 55 1234 5678")
	checkTrunk("Hungary", "+36 06 30 123 4567", "+36 30 123 4567")
	checkTrunk("Russia", "+7 8 912 345 67 89", "+7 912 345 67 89")
	checkTrunk("Italy", "+39 06 1234 5678", "+390612345678") // its zero belongs to the number
}

func TestIntlPhone_NotADecimal(t *testing.T) {
	runLeakCases(t, same("+3.57112053817521e+05", "x +2.46008161864350e-01 y", "+9.95682457049144", "+91.9845012345e+02"))
}

func TestIntlPhone_BeforeOtherText(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"a label", "Phone:+91 98450 12345Email: x", []string{"98450", "12345"}, []string{"Phone:+91 ", "Email: x"}},
		{"a field", "+33 1 42 68 53 00:open", []string{"42 68 53"}, []string{":open"}},
		{"a count", "+91 98450 12345 2 times", []string{"98450", "12345"}, []string{" 2 times"}},
		{"a count with a unit", "+49 30 901820 2x", []string{"901820"}, []string{" 2x"}},
		{"a time", "+49 30 901820 10:30", []string{"901820"}, []string{" 10:30"}},
	})
}

func TestUSPhone_WrappedOverALine(t *testing.T) {
	for _, in := range []string{"Call (415)\n732-2671", "(415)\r\n  732-2671", "+1 415\n732-2671", "(415) 732\n2671 x", "call me at 415\n732-2671", "phone 415-732\n2671"} {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(in)
		if err != nil || strings.Contains(out, "732") || strings.Contains(out, "2671") {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q -> %q restored to %q", in, out, back)
		}
		if again, _ := e.Tokenize(out); again != out {
			t.Errorf("%q changes to %q when sent again", out, again)
		}
	}
	runLeakCases(t, same("445\n593\n3389", "ports 445\n593\n3389", "open 389\n445-3389", "443\n512-1024", "300\n400-5000", "200 300\n8080", "ports: 389-443\n8080", "[389]\n[636]\n[3268]"))
}

func TestIntlPhone_WrappedOverALine(t *testing.T) {
	for _, in := range []string{"Call +91 98450\n12345 now", "+91 98450 \r\n  12345", "+44 20 7946\n0958", "+353\n087 123 4567", "+52 1 55 1234 \n5678", "Call +91 9845-012-\n345.", "+33 1 42 68\n53 00", "+971\n050 123 4567"} {
		e, _ := newTestEngine(t)
		out := mustTokenize(t, e, in)
		if d := stripNonDigits(out); !strings.Contains(d, "555") || strings.Contains(d, stripNonDigits(in)[len(stripNonDigits(in))-6:]) {
			t.Errorf("%q -> %q", in, out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("%q -> %q restored to %q", in, out, back)
		}
		if again := mustTokenize(t, e, out); again != out {
			t.Errorf("%q changes to %q when sent again", out, again)
		}
	}
	runLeakCases(t, same("+100\n+200\n+300 400", "@@ -1,2 +34 @@\n56 78 90 12 34", "+33 100\n200", "\n+91 98450\n 12345 x", "a +20\n30 40 50"))
	runLeakCases(t, []leakCase{{"a list", "+91-9845012345\n3. Jane", []string{"9845012345"}, []string{"\n3. Jane"}}, {"two numbers", "+91 98450 12345\n98450 67890", []string{"98450 12345"}, nil}})
}
