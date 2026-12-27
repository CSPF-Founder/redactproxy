package jsonwalk

import (
	"strings"
	"testing"
)

// A "type" that is no string says nothing about a part, so the part is
// scanned like one without a type.
func TestTokenize_PartWithOddType(t *testing.T) {
	for _, typ := range []string{`null`, `5`, `true`, `{}`, `["text"]`} {
		for _, body := range []string{
			`{"messages":[{"role":"user","content":[{"type":` + typ + `,"text":"10.77.3.9"}]}]}`,
			`{"messages":[{"role":"user","content":{"type":` + typ + `,"text":"10.77.3.9"}}]}`,
			`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":` + typ + `,"text":"10.77.3.9"}]}]}]}`,
			`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":{"type":` + typ + `,"text":"10.77.3.9"}}]}]}`,
		} {
			checkOddType(t, body)
		}
	}
	for _, typ := range []string{`["10.77.3.9"]`, `{"a":"10.77.3.9"}`} {
		checkOddType(t, `{"messages":[{"role":"user","content":[{"type":`+typ+`,"text":"x"}]}]}`)
	}
}

func checkOddType(t *testing.T, body string) {
	t.Helper()
	out, err := Tokenize([]byte(body), newEngine(t).Tokenize)
	if err != nil {
		t.Errorf("%s was refused: %v", body, err)
	} else if strings.Contains(string(out), "10.77.3.9") {
		t.Errorf("%s was sent as %s", body, out)
	}
}
