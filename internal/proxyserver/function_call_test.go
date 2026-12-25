package proxyserver

import (
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// The form before tool_calls: one call, with its arguments in pieces.
func TestChatStream_FunctionCall(t *testing.T) {
	const real = "dc01.acmebank.com"
	for _, finish := range []string{"function_call", ""} { // "": cut off
		for size := 1; size < 30; size += 4 {
			_, got := chatStreamCase(t, real, func(tok string) []string {
				frames := []string{chatFrame(`{"role":"assistant","content":null,"function_call":{"name":"run","arguments":""}}`, "")}
				for _, p := range splitEvery(`{"cmd":"ping `+tok+`\n","n":1}`, size) {
					frames = append(frames, chatFrame(`{"function_call":{"arguments":`+jsonStr(p)+`}}`, ""))
				}
				if finish == "" {
					return frames
				}
				return append(frames, chatFrame(`{}`, finish), "data: [DONE]\n\n")
			})
			name, args := "", ""
			for _, f := range got {
				d := gjson.Get(f, "choices.0.delta")
				if d.Get("tool_calls").Exists() || strings.Contains(f, `"index":-`) {
					t.Fatalf("a tool call: %s", f)
				}
				name += d.Get("function_call.name").String()
				args += d.Get("function_call.arguments").String()
			}
			if name != "run" || args != `{"cmd":"ping `+real+`\n","n":1}` {
				t.Errorf("%d at a time, finish %q: %q(%s)", size, finish, name, args)
			}
		}
	}
	// Beside tool calls, and with everything in one piece.
	_, got := chatStreamCase(t, real, func(tok string) []string {
		return []string{chatFrame(`{"function_call":{"name":"a","arguments":"{\"x\":\"`+tok+`\"}"},"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"b","arguments":"{\"y\":\"`+tok+`\"}"}}]}`, "tool_calls"), "data: [DONE]\n\n"}
	})
	all := strings.Join(got, "\n")
	if strings.Count(all, real) != 2 || strings.Contains(all, "dc01.tok") {
		t.Errorf("the agent got %s", all)
	}
}
