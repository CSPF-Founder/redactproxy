package proxyserver

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func testProxy(t *testing.T, up http.HandlerFunc, maxConcurrent int) string {
	t.Helper()
	upstream := httptest.NewServer(up)
	t.Cleanup(upstream.Close)
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	u, _ := url.Parse(upstream.URL)
	proxy := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...), MaxConcurrent: maxConcurrent}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

func TestStream_ErrorTextRestored(t *testing.T) {
	host := regexp.MustCompile(`tok[0-9a-f]{16}\.com`)
	base := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(r.URL.Path, "chat") {
			_, _ = fmt.Fprintf(w, "data: {\"error\":{\"message\":\"no access to \\\"%s\\\"\",\"code\":1}}\n\n", host.FindString(string(b)))
			return
		}
		_, _ = fmt.Fprintf(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"no access to \\\"%s\\\"\"}}\n\n", host.FindString(string(b)))
	}, 0)
	for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
		resp, err := http.Post(base+path, "application/json", strings.NewReader(`{"model":"m","max_tokens":5,"stream":true,"messages":[{"role":"user","content":"see acmebank.com"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
			if strings.HasPrefix(sc.Text(), "data: ") && strings.Contains(sc.Text(), `no access to \"acmebank.com\"`) {
				found = true
			}
		}
		_ = resp.Body.Close()
		if !found {
			t.Errorf("%s: the error text was not restored", path)
		}
	}
}
