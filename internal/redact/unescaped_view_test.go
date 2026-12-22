package redact

import (
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func jsonIn(s string) string {
	b, _ := json.Marshal(map[string]string{"log": s})
	return string(b)
}

// wrappers put text inside other text, the ways tool output does.
var wrappers = []struct {
	name string
	wrap func(string) string
}{
	{`\n`, func(s string) string { return `scan done\n` + s + `\nend` }},
	{`\r\n`, func(s string) string { return `scan done\r\n` + s + `\r\nend` }},
	{`\t`, func(s string) string { return `scan done\t` + s + `\tend` }},
	{`\\n`, func(s string) string { return `scan done\\n` + s + `\\nend` }},
	{`\u003e`, func(s string) string { return `\u003cb\u003e` + s + `\u003c/b\u003e` }},
	{`\x20`, func(s string) string { return `a\x20` + s + `\x20b` }},
	{`\x1b[31m`, func(s string) string { return `\x1b[31m` + s + `\x1b[0m` }},
	{`\u001b[1;31m`, func(s string) string { return `\u001b[1;31m` + s + `\u001b[0m` }},
	{`\033[31m`, func(s string) string { return `\033[31m` + s + `\033[0m` }},
	{"real color code", func(s string) string { return "\x1b[31m" + s + "\x1b[0m" }},
	{"%20", func(s string) string { return "q=%20" + s + "%20x" }},
	{"%3D", func(s string) string { return "q%3D" + s + "%26x" }},
	{"JSON", func(s string) string { return jsonIn("line one\n" + s + "\nend") }},
	{"JSON in JSON", func(s string) string { return jsonIn(jsonIn("line one\n" + s + "\nend")) }},
	{`JSON with \/`, func(s string) string { return strings.ReplaceAll(jsonIn("x\n"+s+"\nend"), "/", `\/`) }},
	{"HTML", func(s string) string { return "<td>" + html.EscapeString(s) + "</td>" }},
	{"JSON in an HTML attribute", func(s string) string { return `<div data-x="` + html.EscapeString(jsonIn(s)) + `">` }},
	{"URL-encoded", func(s string) string { return "q=" + url.QueryEscape(s) + "&x=1" }},
	{"quotes", func(s string) string { return `"` + s + `"` }},
	{"bytes repr", func(s string) string { return `b'` + s + `'` }},
	{"markdown", func(s string) string { return "**" + s + "** `" + s + "`" }},
	{"table", func(s string) string { return "| a |" + s + "| b |" }},
}

// wrapperGaps are the pairs known not to be covered, all with the whole
// text URL-encoded: a "+" for a space is not decoded (too common in
// ordinary text), and an address with its own characters encoded would
// not restore as it was.
var wrapperGaps = map[string]bool{
	"network.ipv6 in URL-encoded":          true,
	"contact.intl_phone in URL-encoded":    true,
	"secrets.pem_key in URL-encoded":       true,
	"secrets.password_hash in URL-encoded": true,
}

// changedPart is the part of in that tokenizing replaced.
func changedPart(in, out string) string {
	i := 0
	for i < len(in) && i < len(out) && in[i] == out[i] {
		i++
	}
	j := 0
	for j < len(in)-i && j < len(out)-i && in[len(in)-1-j] == out[len(out)-1-j] {
		j++
	}
	return in[i : len(in)-j]
}

func TestWrappers_EveryDetector(t *testing.T) {
	for _, c := range invariantCases(t) {
		plain, _ := newTestEngine(t)
		out, err := plain.Tokenize(c.in1)
		if err != nil {
			t.Fatal(err)
		}
		secret := changedPart(c.in1, out)
		for _, w := range wrappers {
			key := c.name + " in " + w.name
			e, _ := newTestEngine(t)
			in := w.wrap(c.in1)
			got, err := e.Tokenize(in)
			if err != nil {
				t.Fatal(err)
			}
			leaked := got == in || strings.Contains(got, secret)
			if known := wrapperGaps[key]; known != leaked {
				t.Errorf("%s: leaked=%v, listed as a gap=%v\n in  %.300q\n out %.300q", key, leaked, known, in, got)
			}
			// "+1+555-867-5309" is read as an international number, which
			// restores without its separators.
			if c.roundTripWant == "" && key != "contact.phone in URL-encoded" {
				if back := e.Detokenize(got); back != in {
					t.Errorf("%s: restored\n     %.300q\nwant %.300q", key, back, in)
				}
			}
			again, err := e.Tokenize(got)
			if err != nil || again != got {
				t.Errorf("%s: tokenized again\n     %.300q\nwant %.300q", key, again, got)
			}
		}
	}
}

func TestUnescapedView(t *testing.T) {
	cases := []struct{ name, in, gone string }{
		{"PHP URL", `{"siteurl":"https:\/\/portal.acmecorp-fixture.com\/wp"}`, "acmecorp-fixture"},
		{"escaped key", `{"body":"{\"password\":\"Winter#2024x\"}"}`, "Winter#2024x"},
		{"escaped twice", `{\\\"password\\\":\\\"Winter#2024x\\\"}`, "Winter#2024x"},
		{"escape in the value", `{\"password\":\"Win\/ter#2024x\"}`, "ter#2024x"},
		{"known password", `password: Winter#2024x and later "ok\nWinter#2024x"`, "Winter#2024x"},
		{"dashed host", `x\n10-20-30-40.acmecorp-fixture.com`, "20-30-40"},
		{"list", `10.9.1.1\n10.9.2.2\n10.9.3.3`, "10.9.2.2"},
	}
	for _, c := range cases {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, c.gone) {
			t.Errorf("%s: %q still in %q", c.name, c.gone, out)
		}
		if back := e.Detokenize(out); back != c.in {
			t.Errorf("%s: restored %q, want %q", c.name, back, c.in)
		}
	}
}

// A Windows path is not a string of escapes.
func TestUnescapedView_PathsLeftAlone(t *testing.T) {
	e, _ := newTestEngine(t)
	e.SetAllowPatterns([]*regexp.Regexp{regexp.MustCompile(`^nodejs\.org$`)})
	for _, in := range []string{
		`C:\new\table\readme.txt`, `C:\src\nodejs.org\index.js`, `C:\temp\report.py`,
		`printf("%5d%20s\n", n, name)`, `\\nas\tools\run.bat`, `sed 's/\t/ /g'`,
	} {
		if out, err := e.Tokenize(in); err != nil || out != in {
			t.Errorf("Tokenize(%q) = %q, %v", in, out, err)
		}
	}
}
