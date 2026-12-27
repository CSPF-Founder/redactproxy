package proxyserver

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// raw sends a request as written and returns the whole answer.
func raw(t *testing.T, addr, request string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var b strings.Builder
	_ = resp.Header.Write(&b)
	return resp.Status + "\n" + b.String() + "\n" + string(body)
}

// These headers are about one connection, not about the request.
func TestConnectionHeadersStayHere(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Connection", "X-Hop")
		w.Header().Set("X-Hop", "1")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Request-Id", "r1")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	addr := strings.TrimPrefix(newTestServer(t, upstream).URL, "http://")
	body := `{"model":"m","messages":[]}`
	answer := raw(t, addr, "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 27\r\n"+
		"Connection: keep-alive, X-Mine, HTTP2-Settings\r\nX-Mine: 1\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nKeep-Alive: 5\r\n"+
		"Proxy-Connection: keep-alive\r\nTE: trailers\r\nProxy-Authorization: Basic eA==\r\nAuthorization: Bearer k\r\nAnthropic-Beta: b\r\n\r\n"+body)
	for _, h := range []string{"Connection", "X-Mine", "Upgrade", "HTTP2-Settings", "Keep-Alive", "Proxy-Connection", "TE", "Proxy-Authorization"} {
		if got.Get(h) != "" {
			t.Errorf("the provider got %s: %s", h, got.Get(h))
		}
	}
	if got.Get("Authorization") != "Bearer k" || got.Get("Anthropic-Beta") != "b" {
		t.Errorf("the provider got %v", got)
	}
	if strings.Contains(answer, "X-Hop") || strings.Contains(answer, "timeout=5") || !strings.Contains(answer, "Request-Id: r1") {
		t.Errorf("the agent got %s", answer)
	}
}

// What goes over a WebSocket cannot be read, so none is opened.
func TestWebSocketRefused(t *testing.T) {
	reached := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true }))
	defer upstream.Close()
	addr := strings.TrimPrefix(newTestServer(t, upstream).URL, "http://")
	answer := raw(t, addr, "GET /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: x\r\n\r\n")
	if reached || !strings.HasPrefix(answer, "400 ") || !strings.Contains(answer, "WebSocket") {
		t.Errorf("reached %v, answer %s", reached, answer)
	}
}

func TestSwitchingProtocolsIsAnError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\nunread host web01.acmebank.com")
		// The connection stays open, as an upgraded one does.
	}()
	front := newTestServer(t, &httptest.Server{URL: "http://" + l.Addr().String()})
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Post(front.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusBadGateway || strings.Contains(string(body), "acmebank") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}
