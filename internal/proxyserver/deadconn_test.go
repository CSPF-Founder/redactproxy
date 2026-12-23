package proxyserver

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// blackholeRelay forwards TCP to target until frozen, then drops every
// byte both ways without closing anything: what a connection looks like
// after the machine's address changes under it.
func blackholeRelay(t *testing.T, target string) (addr string, freeze func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var frozen atomic.Bool
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if !frozen.Load() {
				if _, err := dst.Write(buf[:n]); err != nil {
					return
				}
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			t.Cleanup(func() { c.Close(); u.Close() })
			go pipe(u, c)
			go pipe(c, u)
		}
	}()
	return ln.Addr().String(), func() { frozen.Store(true) }
}

// A streamed reply on an HTTP/2 upstream connection that goes silent
// mid-stream ends within the health check's timeouts instead of hanging
// until the operating system gives up on the connection.
func TestProxy_DeadUpstreamConnectionDetected(t *testing.T) {
	oldSend, oldPing := h2SendPingTimeout, h2PingTimeout
	h2SendPingTimeout, h2PingTimeout = time.Second, time.Second
	t.Cleanup(func() { h2SendPingTimeout, h2PingTimeout = oldSend, oldPing })

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"m\"}}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(60 * time.Second):
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	relay, freeze := blackholeRelay(t, upstream.Listener.Addr().String())

	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	u, _ := url.Parse("https://" + relay)
	srv := New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...)})
	srv.client.Transport.(*http.Transport).TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	resp, err := http.Post(ts.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 || resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	buf := make([]byte, 4096)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	freeze()
	start := time.Now()
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
		if d := time.Since(start); d > 8*time.Second {
			t.Fatalf("stream ended only after %v", d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("stream still open 20s after the upstream connection went silent")
	}
}

// A healthy upstream that is silent for longer than both ping timeouts
// together, as a slow model is before its next token, keeps its stream:
// it answers the pings, so the health check leaves the connection alone.
func TestProxy_SlowHealthyUpstreamNotCutOff(t *testing.T) {
	oldSend, oldPing := h2SendPingTimeout, h2PingTimeout
	h2SendPingTimeout, h2PingTimeout = 500*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { h2SendPingTimeout, h2PingTimeout = oldSend, oldPing })

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"m\"}}\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(4 * time.Second) // four times send+ping timeout
		io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	u, _ := url.Parse(upstream.URL)
	srv := New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...)})
	srv.client.Transport.(*http.Transport).TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	resp, err := http.Post(ts.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), "message_stop") {
		t.Fatalf("stream cut off: err %v, body %q", err, body)
	}
}

// hangUp closes the client connection without answering, as a
// connection killed by a network change looks to the proxy.
func hangUp(t *testing.T, w http.ResponseWriter) {
	c, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	c.Close()
}

func proxyTo(t *testing.T, upstream string) *httptest.Server {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	u, _ := url.Parse(upstream)
	ts := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...)}))
	t.Cleanup(ts.Close)
	return ts
}

// A request whose connection dies before the provider answers is sent
// again, and the agent gets the answer; after the last try the agent
// gets the error.
func TestProxy_RetriesWhenConnectionLostBeforeAnswer(t *testing.T) {
	old := upstreamRetryWaits
	upstreamRetryWaits = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() { upstreamRetryWaits = old })

	var tries, failFirst atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tries.Add(1)
		if n <= failFirst.Load() {
			hangUp(t, w)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"content":"hi"`) {
			t.Errorf("retried body differs: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"m"}`)
	}))
	t.Cleanup(upstream.Close)
	ts := proxyTo(t, upstream.URL)
	post := func() (int, string) {
		resp, err := http.Post(ts.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	failFirst.Store(2)
	if code, body := post(); code != 200 || !strings.Contains(body, `"ok"`) || tries.Load() != 3 {
		t.Fatalf("after two lost connections: %d %s, %d tries", code, body, tries.Load())
	}
	tries.Store(0)
	failFirst.Store(99)
	if code, _ := post(); code != http.StatusBadGateway || tries.Load() != 3 {
		t.Fatalf("always lost: status %d, %d tries", code, tries.Load())
	}
}

// A reply that breaks off mid-stream breaks the agent's connection too,
// instead of ending it cleanly as if the reply were complete; on the
// Messages API an error event goes first.
func TestProxy_BrokenStreamReachesAgentAsBroken(t *testing.T) {
	for _, tc := range []struct{ path, first string }{
		{"/v1/messages", "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"m\"}}\n\n"},
		{"/v1/chat/completions", "data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"par\"}}]}\n\n"},
	} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, tc.first)
			w.(http.Flusher).Flush()
			hangUp(t, w) // chunked body never terminated: unexpected EOF upstream
		}))
		ts := proxyTo(t, upstream.URL)
		resp, err := http.Post(ts.URL+tc.path, "application/json", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		upstream.Close()
		if err == nil {
			t.Errorf("%s: stream ended cleanly: %q", tc.path, body)
		}
		hasErrEvent := strings.Contains(string(body), "event: error")
		if want := tc.path == "/v1/messages"; hasErrEvent != want {
			t.Errorf("%s: error event %v, want %v: %q", tc.path, hasErrEvent, want, body)
		}
	}
}
