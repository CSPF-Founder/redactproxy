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
