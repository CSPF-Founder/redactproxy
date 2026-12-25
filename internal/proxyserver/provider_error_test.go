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

// Tool calls of one provider's own tools are refused by another.
func TestProviderChanged_ToolCallsRefused(t *testing.T) {
	const body = `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Input tag 'mcp_tool_use' found using 'type' does not match any of the expected tags"}}`
	for _, reply := range []string{body, `{"error":"bad model"}`} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, reply)
		}))
		defer upstream.Close()
		store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()
		to, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		front := httptest.NewServer(New(Config{Upstream: to, Engine: redact.New(store, redact.DefaultDetectors()...), Logger: slog.New(slog.NewTextHandler(&log, nil))}))
		defer front.Close()
		resp, err := http.Post(front.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(got) != reply || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("the provider's error was changed: %d %s", resp.StatusCode, got)
		}
		if said := strings.Contains(log.String(), "This conversation has tool calls from another provider. Start a new one with /clear."); said != (reply == body) {
			t.Errorf("for %s the console says: %s", reply, log.String())
		}
	}
}
