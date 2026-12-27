package proxyserver

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Fields the proxy does not know, in parts of a request it leaves alone.
func TestProxy_UnknownNestedFields(t *testing.T) {
	const host = "portal.acmecorp-fixture.com"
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
	var log bytes.Buffer
	ts := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...), Logger: slog.New(slog.NewTextHandler(&log, nil))}))
	defer ts.Close()
	post := func(path, body string) {
		t.Helper()
		resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || sent != body {
			t.Errorf("%d, sent %s, want %s", resp.StatusCode, sent, body)
		}
	}
	for field, part := range map[string]string{
		"metadata.project":                      `"metadata":{"user_id":"u","project":"for ` + host + `"}`,
		"context_management.edits.instructions": `"context_management":{"edits":[{"type":"compact_20260112"},{"type":"x","instructions":"keep ` + host + `"}]}`,
		"output_config.note.text":               `"output_config":{"effort":"high","note":{"text":"` + host + `"}}`,
		"thinking.hint":                         `"thinking":{"type":"adaptive","hint":["a","` + host + `"]}`,
		"tools.notes":                           `"tools":[{"name":"Bash","description":"d","input_schema":{},"notes":"` + host + `"}]`,
		"mcp_servers.note":                      `"mcp_servers":[{"type":"url","url":"https://x.example.com","note":"` + host + `"}]`,
		"tool_choice.why":                       `"tool_choice":{"type":"auto","why":"` + host + `"}`,
	} {
		log.Reset()
		for range 3 {
			post("/v1/messages", `{"model":"m",`+part+`,"messages":[]}`)
		}
		if n := strings.Count(log.String(), "level=WARN"); n != 1 || !strings.Contains(log.String(), "field="+field+" ") {
			t.Errorf("%s: %d warnings: %s", field, n, log.String())
		}
	}
	log.Reset()
	post("/v1/messages", `{"model":"m","messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":"s","name":"web_search","input":{},"origin":"`+host+`"}]}]}`)
	post("/v1/messages/batches", `{"requests":[{"custom_id":"1","params":{"metadata":{"team":"`+host+`"},"messages":[]}}]}`)
	if n := strings.Count(log.String(), "level=WARN"); n != 2 || !strings.Contains(log.String(), "field=messages.content.origin ") || !strings.Contains(log.String(), "field=metadata.team ") {
		t.Errorf("%d warnings: %s", n, log.String())
	}
	// Nothing to find, and fields that are known.
	log.Reset()
	post("/v1/messages", `{"model":"m","metadata":{"user_id":"`+host+`","trace":"abc"},"thinking":{"type":"enabled","budget_tokens":1024},"tool_choice":{"type":"tool","name":"x"},"tools":[{"name":"Read","description":"see `+host+`","input_schema":{"type":"object"}}],"messages":[]}`)
	if strings.Contains(log.String(), "level=WARN") {
		t.Errorf("warned: %s", log.String())
	}
}
