package redact

import (
	"strings"
	"testing"
)

// A password may look like a number of some kind, and stand elsewhere in the
// text as one, before it or after it, also in another spelling.
func TestNumberAsPassword_ComesBack(t *testing.T) {
	for _, c := range [][2]string{
		{"415-732-2671", "(415) 732-2671"}, {"+1.4157322671", "+1 415 732 2671"}, {"+919845012345", "+91 98450 12345"}, {"+91-98450-12345", "+919845012345"},
		{"+4930901820", "+49 30 901820"}, {"+6591234", "+65 91234"}, {"2345-6789-0124", "2345 6789 0124"}, {"4532015112830366", "4532 0151 1283 0366"},
		{"00:50:56:b9:1c:7e", "00-50-56-B9-1C-7E"}, {"DE89370400440532013000", "DE89 3704 0044 0532 0130 00"}, {"212-45-6789", "212 45 6789"}, {"+442071838750", "020 7183 8750"},
	} {
		for _, other := range c {
			for _, before := range []string{"", "phone ", "ssn: ", "tel ", "card "} {
				for _, text := range []string{
					"sshpass -p " + c[0] + " ssh x\n" + before + other + " end",
					before + other + " end\nsshpass -p " + c[0] + " ssh x",
					before + other + "\nsshpass -p " + c[0] + " ssh x\n" + before + c[0] + "\n" + before + other,
				} {
					e, _ := newTestEngine(t)
					// In one message, and line by line.
					for _, parts := range [][]string{{text}, strings.SplitAfter(text, "\n")} {
						for _, p := range parts {
							if sent, err := e.Tokenize(p); err != nil || e.Detokenize(sent) != p {
								t.Errorf("%q came back as %q (%q, %v)", p, e.Detokenize(sent), sent, err)
							}
						}
					}
				}
			}
		}
	}
}
