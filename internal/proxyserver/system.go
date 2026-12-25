package proxyserver

import (
	"net/http"
	"strings"
	"sync"

	"github.com/CSPF-Founder/redactproxy/internal/jsonwalk"
)

// The top-level system field of a Messages request is never rewritten:
// for Claude Code it is Claude Code's own prompt, which must arrive as
// Claude Code sent it. Other agents put more there. OpenCode adds the
// working directory and the whole AGENTS.md, so a client name in either
// went out as written.
//
// So the field is looked at, not changed. From any client but Claude
// Code, a request whose system prompt holds something this proxy would
// redact is refused, unless the operator started the proxy with
// --allow-unscanned-system. For Claude Code it is only a warning in the
// console: refusing on a wrong guess would stop the session.

type systemCheck struct {
	allow bool // --allow-unscanned-system

	mu     sync.Mutex
	warned map[string]bool // values already warned about
}

// isClaudeCode reports whether r comes from Claude Code, by its
// User-Agent ("claude-cli/2.1.346 (external, cli)"). Another client that
// sends the same one only gets the warning instead of the refusal.
func isClaudeCode(r *http.Request) bool {
	return strings.HasPrefix(r.UserAgent(), "claude-cli/")
}

// checkSystem looks at the system prompt in body, a Messages request, and
// reports whether the request may go on. If not, it has answered it.
func (s *Server) checkSystem(w http.ResponseWriter, r *http.Request, body []byte) bool {
	system := jsonwalk.SystemText(body)
	if system == "" {
		return true
	}
	found, err := s.engine.Find(system)
	if err != nil {
		s.logger.Error("could not check the system prompt; blocking request", "err", err, "path", r.URL.Path)
		writeAPIError(w, http.StatusBadGateway, "api_error", "the system prompt could not be checked; request blocked by the local proxy (the reason is in the proxy's console)")
		return false
	}
	if len(found) == 0 {
		return true
	}
	refuse := !isClaudeCode(r) && !s.system.allow
	var fresh []string
	s.system.mu.Lock()
	if s.system.warned == nil {
		s.system.warned = map[string]bool{}
	}
	for _, f := range found {
		item := f.Type + " " + f.Value
		if len(item) > 80 {
			item = strings.ToValidUTF8(item[:80], "") + "..."
		}
		if refuse || !s.system.warned[item] {
			fresh = append(fresh, item)
		}
		s.system.warned[item] = true
	}
	s.system.mu.Unlock()
	if len(fresh) > 5 {
		fresh = append(fresh[:5], "...")
	}
	if !refuse {
		if len(fresh) > 0 {
			s.logger.Warn("the system prompt holds values this proxy does not redact there; they are sent as they are", "found", fresh, "path", r.URL.Path)
		}
		return true
	}
	s.logger.Warn("request blocked: its system prompt holds sensitive data, and that part of a Messages request is not redacted. Take it out of AGENTS.md or the folder path, use Chat Completions, or start the proxy with --allow-unscanned-system", "found", fresh, "path", r.URL.Path)
	writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "blocked by the local proxy: the system prompt holds sensitive data, and the proxy does not redact that part of a Messages request. The proxy's console lists what was found; for OpenCode it comes from AGENTS.md or the folder path. Remove it, or `redactproxy rules allow` a false match, or use Chat Completions, or start the proxy with --allow-unscanned-system to send it as it is")
	return false
}
