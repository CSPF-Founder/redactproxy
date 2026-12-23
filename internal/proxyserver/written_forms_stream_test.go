package proxyserver

import (
	"strings"
	"testing"
)

// A placeholder written in capitals or defanged, cut anywhere.
func TestTextStream_WrittenForms(t *testing.T) {
	defang := func(s string) string { return strings.NewReplacer(".", "[.]", "@", "[@]").Replace(s) }
	long := strings.Repeat("a", 130)
	for _, real := range []string{"jane@acmebank.com", "dc01.acmebank.com", "10.1.2.61", "00-50-56-A1-B2-C3", "CN=bob,DC=corp,DC=acmebank,DC=com", "DC=ACMEBANK,DC=COM"} {
		for name, form := range map[string]func(string) string{"as it is": func(s string) string { return s }, "capitals": strings.ToUpper, "defanged": defang, "dots only": func(s string) string { return strings.ReplaceAll(s, ".", "[.]") }} {
			for _, around := range []string{"kinit % now", "%", "see [%], or list[1", "http://%/" + long, long + "/%"} {
				for _, size := range []int{1, 3, 1000} {
					var want string
					_, got := chatStreamCase(t, real, func(tok string) []string {
						s := strings.Replace(around, "%", form(tok), 1)
						want = strings.Replace(around, "%", form(real), 1)
						var frames []string
						for i := 0; i < len(s); i += size {
							frames = append(frames, chatFrame(`{"content":`+jsonStr(s[i:min(len(s), i+size)])+`}`, ""))
						}
						return append(frames, chatFrame(`{}`, "stop"), "data: [DONE]\n\n")
					})
					text, _, _ := reassemble(t, got)
					if text["content"] != want {
						t.Errorf("%s, %d at a time: got  %q\nwant %q", name, size, text["content"], want)
					}
				}
			}
		}
	}
}
