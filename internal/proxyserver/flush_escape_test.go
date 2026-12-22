package proxyserver

import (
	"encoding/base64"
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

// A base64 text comes back byte for byte, its placeholder cut anywhere.
func TestTextStream_Base64(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("DB_HOST=10.20.30.40\nAPP_URL=https://portal.acmecorp-fixture.com/login\nMAIL=jane.roe@acmecorp-fixture.com\n"))
	for name, run := range map[string]string{"one line": enc, "wrapped": enc[:76] + "\n" + enc[76:]} {
		for _, size := range []int{1, 7} {
			_, got := chatStreamCase(t, run, func(tok string) []string {
				if !strings.HasPrefix(tok, "tok-blocked-") || strings.ContainsAny(tok, "\n ") {
					t.Fatalf("%s: placeholder %q", name, tok)
				}
				s := "echo " + tok + " | base64 -d"
				var frames []string
				for i := 0; i < len(s); i += size {
					frames = append(frames, chatFrame(`{"content":`+jsonStr(s[i:min(len(s), i+size)])+`}`, ""))
				}
				return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
			})
			text, _, _ := reassemble(t, got)
			if want := "echo " + run + " | base64 -d"; text["content"] != want {
				t.Errorf("%s: got  %q\nwant %q", name, text["content"], want)
			}
		}
	}
}

// A shell prompt right after the output of base64 -w0: two placeholders
// with nothing between them, cut anywhere.
func TestTextStream_PlaceholderAfterPlaceholder(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("DB_HOST=10.20.30.40 and more"))
	for _, next := range []string{"root@web.acmecorp-fixture.com:~#", "10.1.2.3 $", enc} {
		real := enc + next
		for _, size := range []int{1, 5, 1000} {
			_, got := chatStreamCase(t, real, func(tok string) []string {
				if strings.Contains(tok, "acmecorp") || strings.Contains(tok, enc) {
					t.Fatalf("not replaced: %q", tok)
				}
				var frames []string
				for i := 0; i < len(tok); i += size {
					frames = append(frames, chatFrame(`{"content":`+jsonStr(tok[i:min(len(tok), i+size)])+`}`, ""))
				}
				return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
			})
			text, _, _ := reassemble(t, got)
			if text["content"] != real {
				t.Errorf("%d at a time: got  %q\nwant %q", size, text["content"], real)
			}
		}
	}
}

// Two URLs, and two addresses, with nothing or a "_" between them.
func TestTextStream_JoinedURLsAndEmails(t *testing.T) {
	for _, real := range []string{
		"https://portal.acmecorp-fixture.comhttp://10.4.5.6/x", "https://a.acmecorp-fixture.comhttps://b.acmecorp-fixture.comhttps://acmecorp-fixture.com",
		"root@web.acmecorp-fixture.com_root@web.acmecorp-fixture.com", "scan_portal.acmecorp-fixture.com_80.txt",
	} {
		for _, size := range []int{1, 6, 1000} {
			_, got := chatStreamCase(t, real, func(tok string) []string {
				if strings.Contains(tok, "acmecorp") || strings.Contains(tok, "10.4.5") {
					t.Fatalf("not replaced: %q", tok)
				}
				var frames []string
				for i := 0; i < len(tok); i += size {
					frames = append(frames, chatFrame(`{"content":`+jsonStr(tok[i:min(len(tok), i+size)])+`}`, ""))
				}
				return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
			})
			text, _, _ := reassemble(t, got)
			if text["content"] != real {
				t.Errorf("%d at a time: got  %q\nwant %q", size, text["content"], real)
			}
		}
	}
}
