package proxyserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

type panicky struct{}

func (panicky) Detect(text string) ([]redact.Detection, error) {
	if strings.Contains(text, "boom") {
		panic("detector")
	}
	return nil, nil
}

// A request in which a detector panics is refused, nothing of it is sent,
// and the proxy goes on with the next one.
func TestProxy_DetectorPanicRefusesTheRequest(t *testing.T) {
	var sent atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","content":[],"model":"m"}`))
	}))
	defer upstream.Close()
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	u, _ := url.Parse(upstream.URL)
	ts := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, append(redact.DefaultDetectors(), panicky{})...)}))
	defer ts.Close()
	for i, c := range []struct {
		text string
		ok   bool
	}{{"boom", false}, {`say \"boom\"`, false}, {"hello", true}} {
		before := sent.Load()
		resp, err := http.Post(ts.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"`+c.text+`"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if ok := resp.StatusCode == http.StatusOK; ok != c.ok || (sent.Load() > before) != c.ok {
			t.Errorf("request %d: status %d, sent %v", i, resp.StatusCode, sent.Load() > before)
		}
	}
}
