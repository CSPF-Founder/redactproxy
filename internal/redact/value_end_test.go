package redact

import (
	"strings"
	"testing"
)

// What is stored is the value alone, or it is not known where it stands
// without its label.
func TestSecrets_WhereTheyEnd(t *testing.T) {
	const k = "Zk9mQ2vL7xR4nB8aaQ1z"
	for text, value := range map[string]string{
		"client_secret=" + k + "&grant_type=x": k, "https://portal.example.com/cb?client_secret=" + k + "&code=1": k, "refresh_token=" + k + "&client_id=abc": k, "app_secret=" + k + "&debug=1": k,
		"JWT_SECRET=" + k + ".": k, "Set JWT_SECRET=" + k + ".\nDone": k, `"jwt_secret=` + k + `."`: k, "JWT_SECRET=" + k + ", next": k,
		"default password: Welcome@123, change it": "Welcome@123", "initial pwd = Welcome@123, then reset": "Welcome@123", "(pass: Welcome@123, expires soon)": "Welcome@123", "pass: Welcome@123.": "Welcome@123", "pw:Welcome@123;": "Welcome@123",
		"old password Welcome@123, new one": "Welcome@123", "SSHPASS=Harbor2030, x": "Harbor2030", "(temp pw: Welcome@123)": "Welcome@123", "sqlplus scott/Welcome@123@ORCL": "Welcome@123", "set PASSWORD Hunter#22; run": "Hunter#22",
	} {
		e, store := newTestEngine(t)
		out := hidden(t, e, text)
		if _, ok := store.LookupToken(value); !ok || strings.Contains(out, value) {
			t.Errorf("%q was sent as %q, and %q is not stored", text, out, value)
		}
		if out := hidden(t, e, "it was "+value+" then"); strings.Contains(out, value) {
			t.Errorf("after %q, %q was sent as %q", text, value, out)
		}
	}
	e, _ := newTestEngine(t)
	if out := hidden(t, e, "client_secret="+k+"&grant_type=x"); !strings.HasSuffix(out, "&grant_type=x") {
		t.Errorf("sent as %q", out)
	}
}

func TestLinkLogin_DigitsAndSlash(t *testing.T) {
	for _, text := range []string{"https://bob:2024/Winter@portal.acmebank.com/", "http://app:4711/x9Y@10.1.2.3:8080/"} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, "Winter") || strings.Contains(out, "x9Y") {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	unchanged(t, "http://web:3000/@scope/pkg", "http://web:8080/x@y", "http://app:9000/@z.example.com")
}
