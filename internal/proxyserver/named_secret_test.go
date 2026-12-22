package proxyserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A password in a tool call's arguments has only its field name to tell
// it, on both APIs, at any depth, and goes out the same on every resend.
func TestProxy_PasswordInToolArguments(t *testing.T) {
	var sent string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer up.Close()
	ts := proxyTo(t, up.URL)
	args := `{"user": "bob",  "password": "Winter2024x", "list": [{"db": {"DB_PASSWORD": "welcome1"}}], "n": 1}`
	for path, body := range map[string]string{
		"/v1/messages":         `{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"f","input":` + args + `}]}]}`,
		"/v1/chat/completions": `{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"f","arguments":` + jsonStr(args) + `}}]}]}`,
	} {
		var first string
		for range 2 {
			resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || strings.Contains(sent, "Winter2024x") || strings.Contains(sent, "welcome1") || !strings.Contains(sent, "bob") {
				t.Errorf("%s: status %d, sent %s", path, resp.StatusCode, sent)
			}
			if first == "" {
				first = sent
			} else if first != sent {
				t.Errorf("%s: resend differs:\n%s\n%s", path, first, sent)
			}
		}
	}
}
