package proxyserver

import (
	"strings"
	"testing"
)

// A run without a space is cut after 128 characters, but not inside an
// escape, whose last letter would look like part of what follows.
func TestTextStream_EscapeInLongRun(t *testing.T) {
	for _, before := range []string{`\n`, "\x1b[31m", `\x1b[0;31m`, "%22", `\\n`} {
		for pad := 40; pad < 52; pad++ {
			for _, size := range []int{1, 9} {
				var want string
				_, got := chatStreamCase(t, "10.1.2.61", func(tok string) []string {
					form := func(ip string) string { return strings.ReplaceAll(ip, ".", "_") }
					line := strings.Repeat("ab/", pad) + before + "%" + ".xml/" + strings.Repeat("cd/", 60)
					line = strings.Replace(line, "%.xml", "@.xml", 1)
					s := strings.Replace(line, "@", form(tok), 1)
					want = strings.Replace(line, "@", form("10.1.2.61"), 1)
					var frames []string
					for i := 0; i < len(s); i += size {
						frames = append(frames, chatFrame(`{"content":`+jsonStr(s[i:min(len(s), i+size)])+`}`, ""))
					}
					return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
				})
				if text, _, _ := reassemble(t, got); text["content"] != want {
					t.Errorf("%q after %d, %d at a time", before, pad*3, size)
				}
			}
		}
	}
}

func TestChatStream_ErrorBesideChoices(t *testing.T) {
	_, got := chatStreamCase(t, "jane.roe@acmebank.com", func(tok string) []string {
		return []string{chatFrame(`{"content":"hi "}`, ""), `data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"error"}],"error":{"code":500,"message":"no access for ` + tok + `"}}` + "\n\n", "data: [DONE]\n\n"}
	})
	if all := strings.Join(got, "\n"); !strings.Contains(all, "no access for jane.roe@acmebank.com") {
		t.Errorf("the agent got %s", all)
	}
}
