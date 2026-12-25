package jsonwalk

import (
	"strings"
	"testing"
)

// hideClient stands in for the engine: it hides one name.
func hideClient(s string) (string, error) { return strings.ReplaceAll(s, "acmebank", "XX"), nil }

// walkCase is a request body, "@" marking each place the name stands, and
// what of the body must come through unchanged.
func checkWalk(t *testing.T, name, body string, same ...string) {
	t.Helper()
	in := strings.ReplaceAll(body, "@", "acmebank")
	out, err := Tokenize([]byte(in), hideClient)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	got := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(out)) // the same JSON
	if want := strings.ReplaceAll(body, "@", "XX"); got != want {
		t.Errorf("%s:\n got %s\nwant %s", name, got, want)
	}
	for _, s := range same {
		if !strings.Contains(string(out), s) {
			t.Errorf("%s: %q was changed in %s", name, s, out)
		}
	}
}

// Skill and agent lists hold what the user wrote in their files.
func TestTokenize_SkillAndAgentLists(t *testing.T) {
	msg := func(text string) string {
		return `{"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>\n` + text + `\n</system-reminder>"}]}]}`
	}
	checkWalk(t, "skills", msg(`The following skills are available for use with the Skill tool:\n\n- @-report: Write the @ report`))
	checkWalk(t, "agents", msg(`Available agent types for the Agent tool:\n- @-scanner: scans @`))
	checkWalk(t, "calling one", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"Skill","input":{"skill":"@-report"}}]}]}`)
	got := string(Detokenize([]byte(`{"type":"message","content":[{"type":"tool_use","id":"toolu_1","name":"Skill","input":{"skill":"XX-report"}}]}`),
		func(s string) string { return strings.ReplaceAll(s, "XX", "acmebank") }))
	if !strings.Contains(got, `"skill":"acmebank-report"`) {
		t.Errorf("the skill's name is not restored: %s", got)
	}
}

// The domains a search tool is limited to name the client's.
func TestTokenize_SearchToolDomains(t *testing.T) {
	checkWalk(t, "search", `{"tools":[{"type":"web_search_20260209","name":"web_search","max_uses":5,"allowed_domains":["@.com","docs.@.com"],"blocked_domains":["x.@.com"],"user_location":{"type":"approximate"}}],"messages":[]}`,
		`"type":"web_search_20260209","name":"web_search"`)
	checkWalk(t, "fetch", `{"tools":[{"type":"web_fetch_20260209","name":"web_fetch","allowed_domains":["@.com"]}],"messages":[]}`)
	checkWalk(t, "in a batch", `{"requests":[{"custom_id":"a","params":{"tools":[{"type":"web_search_20250305","name":"web_search","allowed_domains":["@.com"]}],"messages":[]}}]}`)
}

// Text in places the API does not document, or that a client gets wrong.
func TestTokenize_OddPlaces(t *testing.T) {
	for name, body := range map[string]string{
		"part without a type":        `{"messages":[{"role":"user","content":[{"text":"see @","note":{"a":["@"]}}]}]}`,
		"plain strings as parts":     `{"messages":[{"role":"user","content":["see @",{"type":"text","text":"and @"},"@"]}]}`,
		"content is one part":        `{"messages":[{"role":"user","content":{"type":"text","text":"see @"}}]}`,
		"messages is a string":       `{"messages":"see @"}`,
		"messages is one message":    `{"messages":{"role":"user","content":"see @"}}`,
		"a message is a string":      `{"messages":["see @",{"role":"user","content":"@"}]}`,
		"result is an object":        `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_@","content":{"stdout":"see @","n":1}}]}]}`,
		"result is one text part":    `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":{"type":"text","text":"@"}}]}]}`,
		"plain strings in a result":  `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":["@",{"text":"@"}]}]}]}`,
		"unknown field on a message": `{"messages":[{"role":"user","content":"hi","name":"@","meta":{"by":"@"}}]}`,
		"unknown field on a part":    `{"messages":[{"role":"user","content":[{"type":"text","text":"hi","title":"@"},{"type":"tool_result","tool_use_id":"t","content":"x","summary":"@"},{"type":"tool_use","id":"t","name":"n","input":{},"note":"@"}]}]}`,
	} {
		if name == "result is an object" {
			body = strings.ReplaceAll(body, "toolu_@", "toolu_1")
		}
		checkWalk(t, name, body)
	}
	// What must arrive as it was, whatever it holds.
	for _, body := range []string{
		`{"messages":[{"role":"user","id":"msg_acmebank","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"acmebank"},"citations":[{"encrypted_index":"acmebank"}]}]}]}`,
		`{"messages":[{"role":"user","content":[{"id":"acmebank","tool_use_id":"acmebank","signature":"acmebank","encrypted_content":"acmebank","cache_control":{"type":"acmebank"}}]}]}`,
		`{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_acmebank","name":"mcp__acmebank__x","input":{},"caller":{"type":"direct"}},{"type":"thinking","thinking":"acmebank","signature":"acmebank"}]}]}`,
	} {
		if out, err := Tokenize([]byte(body), hideClient); err != nil || string(out) != body {
			t.Errorf("%s\n became %s, %v", body, out, err)
		}
	}
}
