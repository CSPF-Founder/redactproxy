package proxyserver

import (
	"strings"
	"testing"
)

// Streamed text cut anywhere must come back as if it had arrived whole,
// also where a token follows an escape or is written in another form.
func TestTextStream_EscapesAndLongRuns(t *testing.T) {
	const email = "bob@acmecorp-fixture.com"
	long := strings.Repeat("字", 60)
	for _, build := range []func(tok string) string{
		func(tok string) string { return `echo -e "\033[31m` + tok + `\033[0m"` },
		func(tok string) string { return `printf "a\n` + tok + `\n"` },
		func(tok string) string { return long + `\n` + tok + long },
		func(tok string) string { return long + "，" + tok + "。" + long },
		func(tok string) string { return long + strings.ReplaceAll(tok, ".", `\.`) + long },
	} {
		var want string
		_, got := chatStreamCase(t, email, func(tok string) []string {
			s := build(tok)
			want = build(email)
			var frames []string
			for _, r := range s { // one character per chunk
				frames = append(frames, chatFrame(`{"content":`+jsonStr(string(r))+`}`, ""))
			}
			return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
		})
		text, _, _ := reassemble(t, got)
		if text["content"] != want {
			t.Errorf("got  %q\nwant %q", text["content"], want)
		}
	}
}

// An address placeholder joined to a "_" in a file name, cut anywhere.
func TestTextStream_AddressInFileName(t *testing.T) {
	const ip = "10.1.2.3"
	for _, shape := range []string{"nmap_IP.xml", "IP_nmap.txt", "nmap_IP_full.xml", "open nmap_IP.xml, then IP_b", `nmap_10\.1.2\.3\.xml`} {
		var want string
		_, got := chatStreamCase(t, ip, func(tok string) []string {
			s := strings.ReplaceAll(shape, "IP", tok)
			want = strings.ReplaceAll(shape, "IP", ip)
			if strings.Contains(shape, `\`) {
				p := strings.Split(tok, ".")
				s = "nmap_" + p[0] + `\.` + p[1] + "." + p[2] + `\.` + p[3] + `\.xml`
			}
			var frames []string
			for _, r := range s {
				frames = append(frames, chatFrame(`{"content":`+jsonStr(string(r))+`}`, ""))
			}
			return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
		})
		text, _, _ := reassemble(t, got)
		if text["content"] != want {
			t.Errorf("got  %q\nwant %q", text["content"], want)
		}
	}
}
