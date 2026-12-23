package redact

import (
	"strings"
	"testing"
)

func TestTokenizeField(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, c := range []struct {
		name, value string
		secret      bool
	}{
		{"password", "Winter2024x", true}, {"db_password", `Win"ter'24x`, true}, {"password", `a\b"c1`, true},
		{"session_id", "550e8400-e29b-41d4-a716-446655440000", true},
		{"api_key", "abcdefghijklmnopqrstuvwxyz0123456789", true},
		{"password", "${DB_PASS}", false}, {"password_file", "notes.txt", false}, {"key", "value", false},
		{"version", "10.3.6.0x", false},
	} {
		out, err := e.TokenizeField(c.name, c.value)
		if err != nil {
			t.Fatal(err)
		}
		if (out != c.value) != c.secret {
			t.Errorf("%s=%q gave %q", c.name, c.value, out)
		}
		if back := e.Detokenize(out); back != c.value {
			t.Errorf("%s: restored %q, want %q", c.name, back, c.value)
		}
		if again, _ := e.TokenizeField(c.name, out); again != out {
			t.Errorf("%s: second pass %q, want %q", c.name, again, out)
		}
	}
	// A host under such a name keeps the shape of a host.
	if out, _ := e.TokenizeField("auth_host", "portal.acmecorp-fixture.com"); !strings.HasPrefix(out, "portal.tok") {
		t.Errorf("host gave %q", out)
	}
}
