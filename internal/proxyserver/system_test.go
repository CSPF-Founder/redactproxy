package proxyserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestProxy_SystemPromptWithClientDataRefused(t *testing.T) {
	const claude, opencode = "claude-cli/2.1.346 (external, cli)", "opencode/latest/2.0.29/cli"
	const data = `"cwd /work, target portal.acmecorp-fixture.com"`
	batch := func(system string) string {
		return `{"requests":[{"custom_id":"1","params":{"system":` + system + `,"messages":[]}}]}`
	}
	one := func(system string) string { return `{"model":"m","system":` + system + `,"messages":[]}` }
	for name, c := range map[string]struct {
		agent, path, body string
		allow             bool
		want              int
	}{
		"opencode, data":         {opencode, "/v1/messages", one(data), false, 400},
		"opencode, blocks":       {opencode, "/v1/messages", one(`[{"type":"text","text":"ok"},{"type":"text","text":` + data + `}]`), false, 400},
		"opencode, count":        {opencode, "/v1/messages/count_tokens", one(data), false, 400},
		"opencode, batch":        {opencode, "/v1/messages/batches", batch(data), false, 400},
		"no agent, data":         {"", "/v1/messages", one(data), false, 400},
		"opencode, flag":         {opencode, "/v1/messages", one(data), true, 200},
		"opencode, clean":        {opencode, "/v1/messages", one(`"cwd /work/eng-0142, be brief, see github.com"`), false, 200},
		"opencode, empty":        {opencode, "/v1/messages", one(`""`), false, 200},
		"opencode, empty blocks": {opencode, "/v1/messages", one(`[]`), false, 200},
		"claude, data":           {claude, "/v1/messages", one(data), false, 200},
		"claude, batch":          {claude, "/v1/messages/batches", batch(data), false, 200},
		"chat":                   {opencode, "/v1/chat/completions", `{"model":"m","messages":[{"role":"system","content":` + data + `}]}`, false, 200},
	} {
		t.Run(name, func(t *testing.T) {
			var sent string
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				sent = string(b)
				_, _ = io.WriteString(w, `{}`)
			}))
			defer up.Close()
			store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			u, _ := url.Parse(up.URL)
			ts := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...), AllowUnscannedSystem: c.allow}))
			defer ts.Close()
			req, _ := http.NewRequest(http.MethodPost, ts.URL+c.path, strings.NewReader(c.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", c.agent)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			reply, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, c.want, reply)
			}
			if c.want != 200 && (sent != "" || strings.Contains(string(reply), "acmecorp")) {
				t.Errorf("sent %q, replied %s", sent, reply)
			}
			if c.want == 200 && !strings.Contains(c.path, "chat") && sent != c.body {
				t.Errorf("sent %s, want it unchanged: %s", sent, c.body)
			}
		})
	}
}
