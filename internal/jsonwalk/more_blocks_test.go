package jsonwalk

import (
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// Parts the API documents and that used to be refused.
func TestTokenize_AdvisorAndSearchResults(t *testing.T) {
	const advisor = `{"messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"advisor","input":{}},{"type":"advisor_tool_result","tool_use_id":"srvtoolu_1","content":%}]}]}`
	const search = `{"messages":[{"role":"user","content":[{"type":"search_result","source":"https://10.77.3.9/x","title":"host 10.77.3.9","content":[{"type":"text","text":"10.77.3.9 is up"}],"citations":{"enabled":true},"cache_control":{"type":"ephemeral"}}]}]}`
	sealed := strings.Replace(advisor, "%", `{"type":"advisor_redacted_result","encrypted_content":"EqQB10.77.3.9=="}`, 1)
	for _, body := range []string{sealed, strings.Replace(advisor, "%", `{"type":"advisor_tool_result_error","error_code":"overloaded"}`, 1)} {
		if out, err := Tokenize([]byte(body), newEngine(t).Tokenize); err != nil || string(out) != body {
			t.Errorf("%s was sent as %s, %v", body, out, err)
		}
	}
	for _, body := range []string{search, strings.Replace(advisor, "%", `{"type":"advisor_result","text":"check 10.77.3.9","stop_reason":"end_turn"}`, 1), strings.Replace(advisor, "%", `{"type":"advisor_result","text":"check 10.77.3.9","encrypted_content":"EqQB"}`, 1)} {
		e := newEngine(t)
		out, err := Tokenize([]byte(body), e.Tokenize)
		if err != nil || strings.Contains(string(out), "10.77.3") {
			t.Errorf("%s was sent as %s, %v", body, out, err)
		}
		if e.Detokenize(string(out)) != body {
			t.Errorf("%s was changed to %s", body, out)
		}
	}
}

func TestTokenizeChat_CustomToolDefinition(t *testing.T) {
	const body = `{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"custom","custom":{"name":"apply_patch","description":"edits files on 10.77.3.9","format":{"type":"grammar","grammar":{"syntax":"lark","definition":"start: WORD // 10.77.3.9"}}}},{"type":"custom","custom":{"name":"x"}}]}`
	out, err := TokenizeChat([]byte(body), newEngine(t).Tokenize)
	if err != nil {
		t.Fatal(err)
	}
	if d := gjson.GetBytes(out, "tools.0.custom.description").String(); strings.Contains(d, "10.77.3") || !strings.HasPrefix(d, "edits files on 198.18.") {
		t.Errorf("sent as %s", out)
	}
	if strings.Contains(string(out), "10.77.3") {
		t.Errorf("a value is left in %s", out)
	}
	if _, err := TokenizeChat([]byte(`{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"custom","custom":{"name":"x","other":"10.77.3.9"}}]}`), newEngine(t).Tokenize); err == nil {
		t.Error("an unknown field was let through")
	}
}
