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
