package proxyserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect from the provider is neither followed (the other host would
// get the client's x-api-key) nor retried, nor passed to the agent.
func TestProxy_RedirectRefused(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		var other, first atomic.Int32
		dst := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			first.Add(1)
			http.Redirect(w, r, dst.URL, code)
		}))
		ts := proxyTo(t, up.URL)
		resp, err := http.Post(ts.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" || other.Load() != 0 || first.Load() != 1 {
			t.Errorf("%d: status %d, Location %q, other host got %d requests, provider got %d; want 502, none, 0, 1",
				code, resp.StatusCode, resp.Header.Get("Location"), other.Load(), first.Load())
		}
		up.Close()
		dst.Close()
	}
}
