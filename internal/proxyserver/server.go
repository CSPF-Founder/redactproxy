// Package proxyserver implements the HTTP proxy that sits between Claude
// Code (pointed here via ANTHROPIC_BASE_URL) and the real Anthropic API.
// It tokenizes real values out of every outbound request body and
// detokenizes them back into every inbound response body, so real PII
// never reaches Anthropic's servers while Claude Code's own tool
// execution, permission dialogs, and UI stay completely native. This
// proxy only ever works at the network layer.
package proxyserver

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/jsonwalk"
	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
	"github.com/tidwall/gjson"
)

const (
	// DefaultMaxBodyBytes bounds how large a single request or
	// non-streaming response body this proxy will buffer in memory. This
	// is the OOM guard: without it, a large tool_result (e.g. reading a
	// big log file) combined with enough concurrent requests could grow
	// memory usage without bound. Streaming responses are bounded
	// per-content-block instead (see the SSE handler), since a stream's
	// total size isn't meaningfully capped by this constant.
	DefaultMaxBodyBytes int64 = 64 << 20 // 64 MiB

	// DefaultMaxConcurrent bounds how many requests may be actively
	// buffering a body at once, the other half of the OOM guard, since
	// the byte cap alone doesn't bound (concurrent requests × cap).
	// Streaming (SSE) responses release their slot as soon as streaming
	// begins (see ServeHTTP) rather than holding it for the connection's
	// full lifetime, because holding it would cap concurrent agentic
	// turns (including parallel subagents sharing one proxy) far below
	// what memory alone would justify. Only the genuinely bounded-but-
	// unbounded-in-aggregate phases (reading+tokenizing a request body,
	// and buffering+detokenizing a non-streaming response body) hold
	// this slot for their duration.
	//
	// What a released slot costs is bounded per stream, not zero. A text
	// block holds back only what SafeFlushPoint/textFlushBoundary are
	// still resolving, a small constant; a tool_use block genuinely
	// accumulates its whole input until content_block_stop, and is capped
	// at MaxBodyBytes for exactly that reason (see handleBlockDelta's
	// input_json_delta case). So per-connection streaming memory is
	// bounded by that cap rather than by this counter.
	DefaultMaxConcurrent = 16
)

// Server is the reverse proxy. Safe for concurrent use: one Server
// serves all requests via its ServeHTTP method.
type Server struct {
	upstream       *url.URL
	client         *http.Client
	engine         *redact.Engine
	maxBodyBytes   int64
	sem            chan struct{}
	logger         *slog.Logger
	debug          *debuglog.Logger
	warnedThinking sync.Map // the conversations warnThinkingLeftOut has warned about
	allowedHosts   map[string]bool
	// blockAttachments and blockImages mirror the engagement's settings
	// (see SetBlockAttachments and SetBlockImages); atomic because
	// rules.json reloads change them while requests are in flight.
	blockAttachments atomic.Bool
	blockImages      atomic.Bool
	blockVideo       atomic.Bool
	blockAudio       atomic.Bool
	system           systemCheck
	fields           fieldCheck
}

// SetBlockVideo sets whether a request carrying a video is refused (see
// jsonwalk.Options). Safe to call while the server is handling requests.
func (s *Server) SetBlockVideo(block bool) {
	s.blockVideo.Store(block)
}

// SetBlockAudio sets whether a request carrying audio is refused (see
// jsonwalk.Options). Safe to call while the server is handling requests.
func (s *Server) SetBlockAudio(block bool) {
	s.blockAudio.Store(block)
}

// SetBlockImages sets whether a request carrying an image is refused (see
// jsonwalk.Options). Safe to call while the server is handling requests.
func (s *Server) SetBlockImages(block bool) {
	s.blockImages.Store(block)
}

// SetBlockAttachments sets whether a request carrying file data the proxy
// cannot read, such as a PDF, is refused (see jsonwalk.Options). Safe to
// call while the server is handling requests.
func (s *Server) SetBlockAttachments(block bool) {
	s.blockAttachments.Store(block)
}

// Config configures a new Server. Upstream and Engine are required;
// everything else has a sane default.
type Config struct {
	Upstream      *url.URL
	Engine        *redact.Engine
	MaxBodyBytes  int64 // 0 => DefaultMaxBodyBytes
	MaxConcurrent int   // 0 => DefaultMaxConcurrent
	Logger        *slog.Logger
	// DebugLogger, if set, receives the "full" tier's request/response
	// body logging; see package debuglog. Nil (the default) disables
	// this entirely at effectively zero per-request cost.
	DebugLogger *debuglog.Logger
	// AllowedHosts are extra DNS names clients may address this proxy by,
	// on top of "localhost" and any IP literal, which are always
	// accepted; see Server.browserOriginProblem.
	AllowedHosts []string
	// AllowUnscannedSystem sends a Messages request's system prompt on even
	// when it holds something the proxy would redact; see checkSystem.
	AllowUnscannedSystem bool
}

// errUpstreamRedirect refuses a redirect from the provider. A model API
// has no reason to send one, and following it would hand the client's
// x-api-key to whatever host it names (Go drops only Authorization and
// cookies). Passing it back is worse: the agent would follow it itself,
// around the proxy, with the unredacted body.
var errUpstreamRedirect = errors.New("the provider answered with a redirect, which the proxy does not follow; check --upstream")

func refuseRedirect(*http.Request, []*http.Request) error { return errUpstreamRedirect }

// h2SendPingTimeout and h2PingTimeout are the upstream transport's HTTP/2
// health check; see New. Variables so a test can shorten them.
var (
	h2SendPingTimeout = 20 * time.Second
	h2PingTimeout     = 10 * time.Second
)

func New(cfg Config) *Server {
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	maxConcurrent := cfg.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultMaxConcurrent
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Clone the stdlib default transport rather than hand-building one:
	// keeps its sane dial/TLS timeouts and only overrides what this
	// proxy specifically needs. ResponseHeaderTimeout is deliberately
	// left unset (no cap): a hard agentic turn can legitimately take
	// several minutes to produce its first token, and this proxy must
	// never be the reason a slow-but-healthy request gets killed.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = maxConcurrent
	transport.IdleConnTimeout = 90 * time.Second
	// Both providers serve HTTP/2. A connection a network change killed
	// (a new address, Wi-Fi to cable, a VPN coming up) sends nothing back
	// and gives no error, so a request on it waited until the operating
	// system gave up, minutes later. With these the transport pings a
	// connection that has been quiet for 20s and drops it if no answer
	// comes in 10s. A provider answers pings while a slow model is still
	// thinking, so a healthy slow request is not affected.
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: h2SendPingTimeout, PingTimeout: h2PingTimeout}

	allowedHosts := make(map[string]bool, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		allowedHosts[normalizeHost(h)] = true
	}

	return &Server{
		allowedHosts: allowedHosts,
		system:       systemCheck{allow: cfg.AllowUnscannedSystem},
		upstream:     cfg.Upstream,
		engine:       cfg.Engine,
		maxBodyBytes: maxBody,
		sem:          make(chan struct{}, maxConcurrent),
		logger:       logger,
		debug:        cfg.DebugLogger,
		client:       &http.Client{Transport: transport, CheckRedirect: refuseRedirect},
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Before anything else for this request, including the tokenize
	// call below, whose new_value/replacement events (at "full" debug
	// level) are the first debug-log events of this round trip, so a
	// rotating debug log (see debuglog.Logger.BeginRoundTrip) checks and
	// rotates, if needed, at this exact boundary rather than reactively
	// mid-round-trip.
	s.debug.BeginRoundTrip()

	if problem := s.browserOriginProblem(r); problem != "" {
		s.logger.Warn("request refused: "+problem, "host", r.Host, "origin", r.Header.Get("Origin"), "path", r.URL.Path)
		writeAPIError(w, http.StatusForbidden, "permission_error", "refused by the local proxy: "+problem)
		return
	}

	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.logger.Warn("request blocked: WebSocket is not supported", "path", r.URL.Path)
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: WebSocket connections are not supported, because what they carry cannot be redacted. Set your agent to use plain HTTP requests")
		return
	}

	if !s.waitForSlot(r) {
		if r.Context().Err() == nil {
			s.logger.Warn("request refused: no free slot; --max-concurrent sets how many there are", "waited", slotWait, "path", r.URL.Path)
			writeAPIError(w, http.StatusServiceUnavailable, "overloaded_error", "proxy at capacity, retry shortly")
		}
		return
	}
	// release is called explicitly once streaming begins (see below) and
	// via this defer on every other exit path (buffered response, or any
	// early return before that point); the released bool makes it safe
	// to call twice, so the defer is a pure safety net, never a double
	// release. Deliberately NOT held for the whole request lifetime: see
	// the early release below for why.
	released := false
	release := func() {
		if !released {
			released = true
			<-s.sem
		}
	}
	defer release()

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	reqBody, err := io.ReadAll(r.Body)
	if err != nil {
		s.logger.Warn("request body too large or unreadable", "err", err, "path", r.URL.Path)
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds the proxy's size limit")
		return
	}

	// A compressed body is opaque to everything below, and the upstream
	// would decompress it and read real values the scan never saw.
	reqBody, err = s.decodeRequestBody(r, reqBody)
	if err != nil {
		s.logger.Error("decode request body; blocking request", "err", err, "path", r.URL.Path)
		writeAPIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "blocked by the local proxy: "+err.Error())
		return
	}

	outBody := reqBody
	// Every request that carries a body goes through a walker, or is
	// refused: only paths whose body format the proxy knows are sent on.
	// A body-less request (Claude Code's GET /api/hello connection check,
	// a GET for batch results) has nothing to redact and goes through.
	if len(reqBody) > 0 {
		chat, known := walkedAPI(r.URL.Path)
		if !known {
			msg := "blocked by the local proxy: " + r.URL.Path + " is not an API it can redact (it handles Anthropic Messages and OpenAI Chat Completions), so the request was not sent"
			if api := unwalkedOpenAIAPI(r.URL.Path); api != "" {
				msg = "blocked by the local proxy: the OpenAI " + api + " API is not supported, so its requests cannot be redacted. Use Chat Completions (/chat/completions) instead"
			}
			s.logger.Warn("request blocked: no redaction support for this path", "method", r.Method, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", msg)
			return
		}
		// Judged on what the body looks like as well as on the header: a
		// JSON body sent as "text/plain" or with no Content-Type can still
		// be parsed as JSON upstream. Anything else (a multipart upload,
		// form data, plain text) cannot be walked, so it is refused.
		if !looksLikeJSON(r.Header.Get("Content-Type")) && !startsLikeJSON(reqBody) {
			s.logger.Warn("request blocked: body is not JSON", "content_type", r.Header.Get("Content-Type"), "path", r.URL.Path)
			writeAPIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "blocked by the local proxy: the request body is not JSON, so it cannot be redacted")
			return
		}
		tokenize := jsonwalk.TokenizeWith
		if chat {
			tokenize = jsonwalk.TokenizeChatWith
		}
		var tokenized []byte
		var err error
		var emptied bool
		for n := 1; ; n++ {
			pass := s.engine.NewPass()
			emptied = false
			tokenized, err = tokenize(reqBody, pass.Tokenize, jsonwalk.Options{
				Field:            pass.TokenizeField,
				BlockAttachments: s.blockAttachments.Load(),
				BlockImages:      s.blockImages.Load(),
				BlockVideo:       s.blockVideo.Load(),
				BlockAudio:       s.blockAudio.Load(),
				LinkHoldsData:    s.linkHoldsData,
				Reply:            s.engine.Reply,
				Thinking: func(signature, text string) (string, error) {
					out, left, err := pass.Thinking(signature, text)
					emptied = emptied || left
					return out, err
				},
			})
			if err != nil || n == redact.MaxPasses || !pass.Stale() {
				break
			}
		}
		if errors.Is(err, jsonwalk.ErrAttachmentBlocked) {
			s.logger.Warn("request blocked: it carries a file attachment and this engagement blocks attachments", "err", err, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: this engagement does not allow file attachments such as PDFs, because their contents cannot be redacted. Remove the attachment, or allow them with `redactproxy rules attachments allow`")
			return
		}
		if errors.Is(err, jsonwalk.ErrVideoBlocked) {
			s.logger.Warn("request blocked: it carries a video and this engagement blocks video", "err", err, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: this engagement does not allow video, because what it shows cannot be redacted. Remove the video, or allow it with `redactproxy rules video allow`")
			return
		}
		if errors.Is(err, jsonwalk.ErrAudioBlocked) {
			s.logger.Warn("request blocked: it carries audio and this engagement blocks audio", "err", err, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: this engagement does not allow audio, because what it says cannot be redacted. Remove the audio, or allow it with `redactproxy rules audio allow`")
			return
		}
		if errors.Is(err, jsonwalk.ErrImageBlocked) {
			s.logger.Warn("request blocked: it carries an image and this engagement blocks images", "err", err, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: this engagement does not allow images, because what they show cannot be redacted. Remove the image, or allow them with `redactproxy rules images allow`")
			return
		}
		if errors.Is(err, jsonwalk.ErrMediaLink) {
			s.logger.Warn("request blocked: it links to an image or file at an address this proxy would redact", "err", err, "path", r.URL.Path)
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: the request links to an image, video, audio or file, and the link holds sensitive data. The provider needs the real link to download it, so it cannot be redacted. Download the file and attach it instead, or `redactproxy rules allow` the host if it is not sensitive data. The link stays in the conversation: start a new one, or rewind to before it")
			return
		}
		if err != nil {
			// Fail closed: a redaction failure must never result in the
			// original (possibly real-PII-bearing) body being forwarded.
			s.logger.Error("tokenize request body; blocking request", "err", err, "path", r.URL.Path)
			status, kind, msg := blockedRequestReason(err)
			writeAPIError(w, status, kind, msg)
			return
		}
		if emptied && err == nil {
			s.warnThinkingLeftOut(reqBody)
		}
		// After the walk, so that a value learned from the messages counts.
		if !chat {
			s.checkFields(r, reqBody)
		}
		if !chat && !s.checkSystem(w, r, reqBody) {
			return
		}
		outBody = tokenized
	}
	s.debug.FullBody("request", r.URL.Path, reqBody, outBody)

	upstreamReq, err := s.buildUpstreamRequest(r, outBody)
	if err != nil {
		s.logger.Error("build upstream request", "err", err)
		writeAPIError(w, http.StatusInternalServerError, "api_error", "failed to construct upstream request")
		return
	}

	resp, err := s.sendUpstream(r, upstreamReq, outBody)
	if err != nil {
		if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			// The agent gave up waiting (its own timeout or retry, or the
			// user stopped it): its choice, not a fault, and nobody is
			// left to answer.
			s.logger.Info("agent cancelled the request before the provider answered", "path", r.URL.Path)
			return
		}
		s.logger.Error("upstream request failed", "err", err, "path", r.URL.Path)
		writeAPIError(w, http.StatusBadGateway, "api_error", "request to provider failed")
		return
	}
	defer func() { _ = resp.Body.Close() }() // read side; nothing to flush

	if resp.StatusCode == http.StatusSwitchingProtocols {
		s.logger.Error("the provider answered with a change of protocol, which this proxy cannot redact", "path", r.URL.Path)
		writeAPIError(w, http.StatusBadGateway, "api_error", "the provider answered with a change of protocol, which the local proxy cannot redact")
		return
	}

	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		// Release the concurrency slot now, before streaming, not at the
		// end of ServeHTTP. That slot exists to bound MEMORY from
		// buffering a body (see DefaultMaxConcurrent's doc comment),
		// but an SSE stream's per-connection memory footprint stays small
		// regardless of how long it runs or how much text flows through
		// it: each content block only ever holds back text
		// engine.SafeFlushPoint is still resolving a genuine partial
		// match against a known credential span, not the whole response,
		// so per-block buffering is bounded by the longest currently-
		// registered span, not by total response size. Holding the slot
		// for the full streaming duration doesn't protect anything memory-
		// related; it only caps how many concurrent agentic turns can
		// be in flight, and since Claude Code's own subagents (Task
		// tool) share this same proxy and pool, a single busy session
		// running a few parallel subagents could exhaust
		// DefaultMaxConcurrent on its own well before any real memory
		// pressure existed. Buffered (non-streaming) responses still
		// hold the slot through proxyBuffered below, via the deferred
		// release; that path genuinely buffers up to maxBodyBytes and
		// still needs the guard.
		release()
		if isChatCompletions(r.URL.Path) {
			s.proxyChatSSE(w, resp, r.URL.Path)
		} else {
			s.proxySSE(w, resp, r.URL.Path)
		}
		return
	}
	s.proxyBuffered(w, resp, r.URL.Path)
}

// slotWait is how long a request waits for a slot. Parallel subagents
// send their requests together, and each slot is held until the provider
// begins to answer. A variable so a test can shorten it.
var slotWait = 30 * time.Second

// waitForSlot takes one of the slots that bound how many bodies are in
// memory at once. A waiting request has not been read yet. It is false if
// none got free in time or the client went away.
func (s *Server) waitForSlot(r *http.Request) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(slotWait)
	defer timer.Stop()
	select {
	case s.sem <- struct{}{}:
		return true
	case <-timer.C:
	case <-r.Context().Done():
	}
	return false
}

// linkHoldsData reports whether link holds anything the engine would
// redact.
func (s *Server) linkHoldsData(link string) (bool, error) {
	found, err := s.engine.Find(link)
	return len(found) > 0, err
}

// browserOriginProblem reports why r looks like it was sent by a web
// page rather than by a client pointed at this proxy on purpose, or ""
// if it doesn't.
//
// The proxy has no authentication and detokenizes every response, and it
// listens on a well-known local port, which makes it a target for any
// page open in the operator's browser. Some placeholders are cheap to
// enumerate (a fake IPv4 is a small counter plus the real host octet), so
// a page that can read responses can recover real addresses with an API
// key of its own. Two routes get it there, and both show up in headers
// the page cannot forge:
//
//   - DNS rebinding: the page's own hostname is re-pointed at this
//     machine, so its requests are same-origin and readable. They arrive
//     with that hostname in Host. A client configured with an IP or
//     "localhost" never sends a DNS name there, so only "localhost", IP
//     literals and names the operator listed are accepted.
//   - A cross-origin request straight at the IP: Host is fine, but the
//     browser attaches Origin (and Sec-Fetch-Site) naming the page. An
//     Origin is accepted only when it is this proxy's own address.
//
// An IP-literal Host is accepted whatever the address, so a proxy bound
// to 0.0.0.0 keeps working for clients that reach it by LAN IP.
func (s *Server) browserOriginProblem(r *http.Request) string {
	if !s.hostAllowed(r.Host) {
		return "Host is not an IP address, localhost, or a name given with --allow-host"
	}
	// Same-origin only, not merely "an allowed host": a page served from
	// a bare IP address, or from another port on localhost, would pass a
	// host check and is still somebody else's page.
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return "cross-origin browser request"
		}
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return "cross-site browser request"
	}
	return ""
}

func (s *Server) hostAllowed(hostport string) bool {
	host := normalizeHost(hostport)
	if host == "localhost" || s.allowedHosts[host] {
		return true
	}
	_, err := netip.ParseAddr(host)
	return err == nil
}

// normalizeHost reduces a Host header or --allow-host value to a bare
// lowercase hostname or IP: no port, no IPv6 brackets or zone, no
// trailing dot.
func normalizeHost(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i != -1 {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// decodeRequestBody undoes the request's Content-Encoding so the body
// can be scanned, and drops the header: the body is then forwarded
// uncompressed. Claude Code gzips large requests it sends straight to
// api.anthropic.com, though not ones sent to a custom base URL today.
//
// gzip is the only coding handled. Any other one is refused, because a
// body this proxy cannot read is one it cannot redact. The decompressed
// size is held to the same limit as an uncompressed body, so a small
// compressed request cannot expand without bound.
func (s *Server) decodeRequestBody(r *http.Request, body []byte) ([]byte, error) {
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("request body is not valid gzip: %w", err)
		}
		decoded, err := io.ReadAll(io.LimitReader(zr, s.maxBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("request body is not valid gzip: %w", err)
		}
		if int64(len(decoded)) > s.maxBodyBytes {
			return nil, fmt.Errorf("decompressed request body exceeds the proxy's size limit")
		}
		r.Header.Del("Content-Encoding")
		return decoded, nil
	default:
		return nil, fmt.Errorf("request Content-Encoding %q cannot be scanned; send the body uncompressed or as gzip", encoding)
	}
}

// upstreamRetryWaits are the pauses before each new try of a request
// whose connection to the provider failed before any answer came back.
// A package var so tests can shorten it.
var upstreamRetryWaits = []time.Duration{time.Second, 3 * time.Second}

// sendUpstream sends req, and sends the request again on a fresh
// connection if the first one fails before the provider answers: a
// VPN coming up or a Wi-Fi change kills the open connection under a
// request in flight (the HTTP/2 health check reports it as "client
// connection lost"), and the network usually works again a second
// later. The body is already in memory, so a new try is cheap; if the
// provider had started on the lost request, that work is paid for
// twice, which beats failing the agent's turn. A reply that has begun
// is never retried here (see abortBrokenStream).
func (s *Server) sendUpstream(r *http.Request, req *http.Request, body []byte) (*http.Response, error) {
	resp, err := s.client.Do(req)
	for i := 0; err != nil && !errors.Is(err, errUpstreamRedirect) && i < len(upstreamRetryWaits); i++ {
		if r.Context().Err() != nil {
			return nil, r.Context().Err()
		}
		s.logger.Warn("connection to the provider failed before it answered (network change?); trying again",
			"err", err, "wait", upstreamRetryWaits[i], "try", i+2, "path", r.URL.Path)
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(upstreamRetryWaits[i]):
		}
		next, berr := s.buildUpstreamRequest(r, body)
		if berr != nil {
			return nil, err
		}
		resp, err = s.client.Do(next)
	}
	return resp, err
}

func (s *Server) buildUpstreamRequest(r *http.Request, body []byte) (*http.Request, error) {
	dst := *s.upstream
	dst.Path = singleJoiningSlash(s.upstream.Path, r.URL.Path)
	dst.RawQuery = r.URL.RawQuery

	req, err := http.NewRequestWithContext(r.Context(), r.Method, dst.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = r.Header.Clone()
	dropConnectionHeaders(req.Header)
	req.Header.Del("Host")
	// Let the Transport negotiate its own Accept-Encoding and
	// transparently decompress the response: if the client's own
	// Accept-Encoding header were forwarded as-is, Go's http.Transport
	// disables its automatic gzip handling (per its own documented
	// behavior: it only auto-decompresses when IT set the header), and
	// every downstream read of resp.Body here assumes plain-text JSON.
	req.Header.Del("Accept-Encoding")
	req.ContentLength = int64(len(body))
	req.Host = s.upstream.Host
	return req, nil
}

// proxyBuffered handles a non-streaming response: buffer (bounded),
// detokenize if JSON, forward.
func (s *Server) proxyBuffered(w http.ResponseWriter, resp *http.Response, path string) {
	limited := io.LimitReader(resp.Body, s.maxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		s.logger.Error("read upstream response", "err", err)
		writeAPIError(w, http.StatusBadGateway, "api_error", "failed reading upstream response")
		return
	}
	if int64(len(body)) > s.maxBodyBytes {
		s.logger.Error("upstream response exceeded max body size", "max", s.maxBodyBytes)
		writeAPIError(w, http.StatusBadGateway, "api_error", "upstream response exceeded the proxy's size limit")
		return
	}

	if resp.StatusCode == http.StatusBadRequest && bytes.Contains(body, []byte("mcp_tool_use")) {
		s.logger.Warn("This conversation has tool calls from another provider. Start a new one with /clear.")
	}

	outBody := body
	ct := resp.Header.Get("Content-Type")
	isJSON := looksLikeJSON(ct) || !looksLikeJSONLines(ct) && startsLikeJSON(body) // some servers label it text/plain
	switch {
	case len(body) == 0:
	case isJSON && isChatCompletions(path):
		outBody = jsonwalk.DetokenizeChatReply(body, s.engine.Detokenize, s.replySaver())
	case isJSON:
		outBody, err = jsonwalk.DetokenizeReply(body, s.engine.Detokenize, s.replySaver())
	case looksLikeJSONLines(ct):
		// A batch's results: one JSON document per line, each wrapping
		// an ordinary response message (see jsonwalk.collectPaths).
		lines := bytes.Split(body, []byte("\n"))
		for i, line := range lines {
			if len(bytes.TrimSpace(line)) > 0 && err == nil {
				lines[i], err = jsonwalk.DetokenizeReply(line, s.engine.Detokenize, s.replySaver())
			}
		}
		outBody = bytes.Join(lines, []byte("\n"))
	}
	if err != nil {
		s.logger.Error("could not save the model's reasoning; the agent gets an error, since it could not send the reply back", "err", err, "path", path)
		writeAPIError(w, http.StatusBadGateway, "api_error", "the local proxy could not save the model's reasoning; see its console")
		return
	}
	s.debug.FullBody("response", path, outBody, body) // (real, tokenized) -- detokenize direction, so real is the OUTPUT here

	copyHeader(w.Header(), resp.Header)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(outBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(outBody)
}

// replySaver saves what the model wrote; see redact's replies.go.
func (s *Server) replySaver() jsonwalk.SaveReply {
	return jsonwalk.SaveReply{Text: s.saveReply, Thinking: s.engine.SaveThinking}
}

// warnThinkingLeftOut says, once per conversation, that some of the
// model's reasoning was left out of a request.
func (s *Server) warnThinkingLeftOut(body []byte) {
	id := gjson.GetBytes(body, "metadata.user_id").String() // Claude Code's names the session
	if id == "" {
		id = gjson.GetBytes(body, "messages.0").Raw
	}
	key := sha256.Sum256([]byte(id))
	if _, warned := s.warnedThinking.LoadOrStore(key, true); !warned {
		s.logger.Warn("some of the model's earlier reasoning was sent back without its text: it holds a value that must be hidden, and signed text cannot be changed. The conversation goes on as usual")
	}
}

// isChatCompletions reports whether path is an OpenAI Chat Completions
// endpoint, whose bodies take the Chat Completions walker instead of the
// Messages one. Providers mount it under different prefixes
// ("/v1/chat/completions", z.ai's "/api/paas/v4/chat/completions"), so
// only the ending is matched. Every other path keeps the Messages walker.
func isChatCompletions(path string) bool {
	return strings.HasSuffix(strings.TrimSuffix(path, "/"), "/chat/completions")
}

// blockedRequestReason is what the client is told when redaction fails.
// Named causes: the walker's shape errors, whose message may quote an
// unrecognized key or type from the request (see jsonwalk.ShapeError),
// and running out of IPv4 network placeholders. Any other error (a
// detector or a token mint failing) can quote a detected real value, so
// it gets the generic message; the console log has the detail.
func blockedRequestReason(err error) (status int, kind, msg string) {
	var shape *jsonwalk.ShapeError
	switch {
	case errors.As(err, &shape):
		m := shape.Error()
		if len(m) > 400 {
			m = strings.ToValidUTF8(m[:400], "") + "..."
		}
		return http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: " + m
	case errors.Is(err, tokenstore.ErrIPv4Exhausted):
		return http.StatusBadGateway, "api_error", "blocked by the local proxy: it has used every placeholder for IPv4 networks in this engagement. Restart it with --extended-ipv4-pool to continue, if that is not already on"
	default:
		return http.StatusBadGateway, "api_error", "redaction failed; request blocked by the local proxy (the reason is in the proxy's console)"
	}
}

// walkedAPI reports whether a request body sent to path has a walker,
// and which: the Chat Completions one, or the Messages one for Anthropic's
// /v1/messages, /v1/messages/count_tokens and /v1/messages/batches under
// any prefix (z.ai mounts them under /api/anthropic). The match is exact
// and case-sensitive, as the providers' own routing is; every other path
// with a body is refused, so a new or unexpected API cannot slip through
// a walker that does not know its fields.
func walkedAPI(path string) (chat, known bool) {
	if isChatCompletions(path) {
		return true, true
	}
	p := strings.TrimSuffix(path, "/")
	for _, end := range []string{"/v1/messages", "/v1/messages/count_tokens", "/v1/messages/batches"} {
		if strings.HasSuffix(p, end) {
			return false, true
		}
	}
	return false, false
}

// unwalkedOpenAIAPI names the OpenAI API path is for, if it is one whose
// request bodies carry conversation text but have no walker here: the
// Responses API ("/responses" and everything under it), legacy text
// completions ("/completions", not "/chat/completions"), and embeddings.
// Sent through the Messages walker, such a body would find nothing it
// recognizes and go upstream unchanged. Used for a more helpful refusal
// message; walkedAPI decides what is refused.
func unwalkedOpenAIAPI(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, seg := range segs {
		if seg == "responses" {
			return "Responses"
		}
		if i != len(segs)-1 {
			continue
		}
		switch {
		case seg == "embeddings":
			return "Embeddings"
		case seg == "completions" && (i == 0 || segs[i-1] != "chat"):
			return "legacy Completions"
		}
	}
	return ""
}

// looksLikeJSON reports whether a Content-Type header declares JSON:
// application/json or any "+json" structured-syntax type, with or
// without parameters. Media types are case-insensitive (RFC 9110).
func looksLikeJSON(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// looksLikeJSONLines reports whether a Content-Type header declares
// newline-delimited JSON, which is how the API serves batch results.
func looksLikeJSONLines(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "application/x-jsonl", "application/jsonl", "application/x-ndjson", "application/jsonlines":
		return true
	}
	return false
}

// startsLikeJSON reports whether body opens a JSON object or array,
// whatever its Content-Type says. Deliberately not a validity check: a
// body that starts like JSON but is malformed or truncated still carries
// its real values, and routing it to jsonwalk.Tokenize gets it blocked
// there instead of forwarded. A bare JSON scalar doesn't count: no API
// request body is one, and it would make plain text like "123" qualify.
func startsLikeJSON(body []byte) bool {
	// A UTF-8 byte-order mark ahead of the JSON is skipped for this test
	// only; the walker then rejects the body, BOM and all, as malformed.
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// connectionHeaders are about one connection, not about what is sent over
// it (RFC 9110, 7.6.1), as is every header that Connection names. Each
// side of this proxy has a connection of its own.
var connectionHeaders = []string{
	"Connection", "Upgrade", "HTTP2-Settings", "Keep-Alive", "Proxy-Connection",
	"TE", "Trailer", "Transfer-Encoding", "Proxy-Authorization", "Proxy-Authenticate",
}

func dropConnectionHeaders(h http.Header) {
	for _, v := range h["Connection"] {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range connectionHeaders {
		h.Del(name)
	}
}

func copyHeader(dst, src http.Header) {
	src = src.Clone()
	dropConnectionHeaders(src)
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	// Content-Length is recomputed by the caller after any body
	// rewriting, and Content-Encoding would desync from a rewritten body
	// (upstream compression, if any, was already transparently decoded
	// by the Go HTTP client's Transport before we ever see resp.Body).
	dst.Del("Content-Length")
	dst.Del("Content-Encoding")
}

func writeAPIError(w http.ResponseWriter, status int, errType, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "error",
		"error": map[string]string{
			"type":    errType,
			"message": message,
		},
	})
}

// singleJoiningSlash joins a base path and a request path with exactly
// one slash between them, matching the join behavior of
// net/http/httputil.ReverseProxy's own director.
func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
