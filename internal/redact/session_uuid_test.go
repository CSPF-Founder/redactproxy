package redact

import (
	"strings"
	"testing"
)

// A lower-case UUID is a session ID, not a tool's label.
func TestSessionCookie_LowerCaseUUID(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	for _, in := range []string{"session_id=" + id, "Cookie: PHPSESSID=" + id, `{"name":"JSESSIONID","value":"` + id + `"}`} {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, id) {
			t.Errorf("sent as is: %q", out)
		}
		if back := e.Detokenize(out); back != in {
			t.Errorf("restored %q, want %q", back, in)
		}
	}
}
