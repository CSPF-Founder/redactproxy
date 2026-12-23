package jsonwalk

import (
	"strconv"
	"strings"
	"testing"
)

func reminderTexts() []string {
	var out []string
	for _, p := range append([]string{environmentContextPrefix}, knownFixedReminderPrefixes...) {
		out = append(out, "<system-reminder>"+p+"\nreal-target.example</system-reminder>")
	}
	return out
}

func mustScan(t *testing.T, name, body string, walk func([]byte, func(string) (string, error)) ([]byte, error)) {
	t.Helper()
	out, err := walk([]byte(body), func(s string) (string, error) {
		return strings.ReplaceAll(s, "real-target.example", "TOK"), nil
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if strings.Contains(string(out), "real-target") || !strings.Contains(string(out), "TOK") {
		t.Errorf("%s: not scanned: %s", name, out)
	}
}

// Nothing vouches for a reminder tag in Chat Completions.
func TestTokenizeChat_ReminderTagIsNoExemption(t *testing.T) {
	for _, r := range reminderTexts() {
		q := strconv.Quote(r)
		mustScan(t, "user", `{"messages":[{"role":"user","content":`+q+`}]}`, TokenizeChat)
		mustScan(t, "tool", `{"messages":[{"role":"tool","tool_call_id":"a","content":`+q+`}]}`, TokenizeChat)
		args := strconv.Quote(`{"a":` + q + `}`)
		mustScan(t, "arguments", `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"f","arguments":`+args+`}}]}]}`, TokenizeChat)
	}
}

// Nor inside a tool's result or a tool call's input on the Messages API.
func TestTokenize_ReminderTagInToolTrafficIsNoExemption(t *testing.T) {
	for _, r := range reminderTexts() {
		q := strconv.Quote(r)
		for name, block := range map[string]string{
			"result string": `{"type":"tool_result","tool_use_id":"a","content":` + q + `}`,
			"result blocks": `{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":` + q + `}]}`,
			"input":         `{"type":"tool_use","id":"a","name":"f","input":{"a":` + q + `}}`,
		} {
			msg := `{"messages":[{"role":"user","content":[` + block + `]}]}`
			mustScan(t, name, msg, Tokenize)
			mustScan(t, name+" in a batch", `{"requests":[{"custom_id":"1","params":`+msg+`}]}`, Tokenize)
		}
	}
}
