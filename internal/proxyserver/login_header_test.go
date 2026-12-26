package proxyserver

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The login header reaches the provider as the agent sent it: on every one
// of many requests at once, when a request is sent again, and after an
// answer that refuses it.
func TestProxy_LoginHeaderIsPassedOnUnchanged(t *testing.T) {
	old := upstreamRetryWaits
	upstreamRetryWaits = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { upstreamRetryWaits = old })

	var mu sync.Mutex
	got := map[string][]string{} // by request: what each try carried
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		id := r.Header.Get("X-Test-Id")
		mu.Lock()
		got[id] = append(got[id], fmt.Sprintf("%q %q %q", r.Header["Authorization"], r.Header["X-Api-Key"], r.Header["Anthropic-Beta"]))
		try := len(got[id])
		mu.Unlock()
		switch {
		case strings.HasSuffix(id, "0") && try == 1:
			hangUp(t, w)
		case strings.HasSuffix(id, "1"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"no"}}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","content":[],"model":"m"}`)
		}
	}))
	t.Cleanup(upstream.Close)
	ts := proxyTo(t, upstream.URL)

	const n = 200
	want := func(i int) (auth, key string) {
		return fmt.Sprintf("Bearer login-%03d_jane.roe@acmebank.com+/=~%s", i, strings.Repeat("aB3-", 40)), fmt.Sprintf("key-%03d 10.20.4.11", i)
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			req, _ := http.NewRequest("POST", ts.URL+"/v1/messages", strings.NewReader(fmt.Sprintf(`{"model":"m","messages":[{"role":"user","content":"jane.roe@acmebank.com %d"}]}`, i)))
			auth, key := want(i)
			req.Header["Authorization"], req.Header["X-Api-Key"] = []string{auth}, []string{key}
			req.Header["Anthropic-Beta"] = []string{"a-1", "b-2"}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Test-Id", fmt.Sprint(i))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if refused := resp.StatusCode == http.StatusUnauthorized; refused != (i%10 == 1) {
				t.Errorf("request %d: status %d", i, resp.StatusCode)
			}
		})
	}
	wg.Wait()
	for i := range n {
		auth, key := want(i)
		tries := got[fmt.Sprint(i)]
		wantTries := 1
		if i%10 == 0 {
			wantTries = 2
		}
		if len(tries) != wantTries {
			t.Errorf("request %d reached the provider %d times", i, len(tries))
		}
		for _, h := range tries {
			if h != fmt.Sprintf("%q %q %q", []string{auth}, []string{key}, []string{"a-1", "b-2"}) {
				t.Errorf("request %d: the provider got %s", i, h)
			}
		}
	}
}
