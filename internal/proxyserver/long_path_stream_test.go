package proxyserver

import (
	"regexp"
	"strings"
	"testing"
)

// A placeholder far into a run with no space, cut anywhere: text is let go
// after 128 characters without a separator, but never inside one.
func TestTextStream_PlaceholderInLongPath(t *testing.T) {
	long := "/srv/" + strings.Repeat("abcdefgh/", 20)
	for _, real := range []string{
		"10.1.2.61", "ip-10-1-2-61.acmebank.com", "dc01.acmebank.com", "2a03:2880:f12f:83:face:b00c:1:25de", "00:50:56:a1:b2:c3", "00-50-56-A1-B2-C3",
		"+91-98450-12345", "415-732-2671", "AKIAQ7XRPLMN2VBTCD4E", "jane.roe@acmebank.com",
	} {
		for _, around := range []string{long + "%", long + "%" + long, "x" + long + "a_%_b" + long} {
			for _, size := range []int{1, 7, 50} {
				var want string
				_, got := chatStreamCase(t, real, func(tok string) []string {
					s := strings.Replace(around, "%", tok, 1)
					want = strings.Replace(around, "%", real, 1)
					var frames []string
					for i := 0; i < len(s); i += size {
						frames = append(frames, chatFrame(`{"content":`+jsonStr(s[i:min(len(s), i+size)])+`}`, ""))
					}
					return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
				})
				if text, _, _ := reassemble(t, got); text["content"] != want {
					t.Errorf("%s, %d at a time, in %.12q: got ...%q", real, size, around[len(long):], text["content"][max(0, len(long)-10):min(len(text["content"]), len(long)+60)])
				}
			}
		}
	}
}

// The same for placeholders the model writes in a form it was not sent.
func TestTextStream_OwnFormInLongPath(t *testing.T) {
	long := "/srv/" + strings.Repeat("abcdefgh/", 20)
	otherHost := func(s string) string { return strings.TrimSuffix(s, "61") + "177" }
	dashes := func(s string) string { return strings.NewReplacer(".", "-", ":", "-").Replace(s) }
	underscores := func(s string) string { return strings.ReplaceAll(s, ".", "_") }
	reverseZone := func(s string) string {
		p := strings.Split(s, ".")
		return p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa"
	}
	for _, c := range []struct {
		name, real string
		form       func(string) string
	}{
		{"another host", "10.1.2.61", otherHost},
		{"dashed IPv4", "10.1.2.61", dashes},
		{"dashed, another host", "10.1.2.61", func(s string) string { return dashes(otherHost(s)) }},
		{"IPv6, another host", "2a03:2880:f12f:83::61", otherHost},
		{"IPv6 and a port", "2a03:2880:f12f:83:face:b00c:1:25de", func(s string) string { return s + ":8443" }},
		{"IPv4 with underscores", "10.1.2.61", underscores},
		{"underscores, another host", "10.1.2.61", func(s string) string { return underscores(otherHost(s)) }},
		{"reverse zone", "10.1.2.61", reverseZone},
		{"MAC with dashes", "00:50:56:a1:b2:c3", dashes},
		{"MAC without leading zeros", "00:50:56:a1:b2:c3", func(s string) string {
			return regexp.MustCompile(`(^|:)0`).ReplaceAllString(s, "$1")
		}},
		{"MAC in capitals", "00:50:56:a1:b2:c3", strings.ToUpper},
		{"phone with dots", "415-732-2671", func(s string) string { return strings.ReplaceAll(s, "-", ".") }},
		{"phone with dashes", "+91 98450 12345", func(s string) string { return strings.ReplaceAll(s, " ", "-") }},
		{"subdomain", "acmebank.com", func(s string) string { return "files." + s }},
		{"no ending", "acmebank.com", func(s string) string { return strings.TrimSuffix(s, ".com") }},
	} {
		for _, around := range []string{long + "%", long + "%/" + long, "x" + long + "a_%_b" + long} {
			for _, size := range []int{1, 3, 11, 50} {
				var want string
				_, got := chatStreamCase(t, c.real, func(tok string) []string {
					s := strings.Replace(around, "%", c.form(tok), 1)
					want = strings.Replace(around, "%", c.form(c.real), 1)
					if c.name == "no ending" {
						want = strings.Replace(around, "%", c.real, 1)
					}
					var frames []string
					for i := 0; i < len(s); i += size {
						frames = append(frames, chatFrame(`{"content":`+jsonStr(s[i:min(len(s), i+size)])+`}`, ""))
					}
					return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
				})
				if text, _, _ := reassemble(t, got); text["content"] != want {
					t.Errorf("%s, %d at a time: got ...%q", c.name, size, text["content"][max(0, len(long)-10):min(len(text["content"]), len(long)+60)])
				}
			}
		}
	}
}
