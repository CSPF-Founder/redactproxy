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
