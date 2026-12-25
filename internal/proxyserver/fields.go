package proxyserver

import (
	"net/http"
	"strings"
	"sync"

	"github.com/CSPF-Founder/redactproxy/internal/jsonwalk"
)

// fieldCheck remembers the unknown fields of Messages requests.
type fieldCheck struct {
	mu     sync.Mutex
	warned map[string]bool   // fields already warned about
	clean  map[string]string // the text a field had when nothing was found
}

// maxFields bounds what is remembered: field names come from the client.
const maxFields = 1000

// checkFields looks at the fields of body, a Messages request, that are sent
// as they are and that this version does not know. If one holds something the
// proxy would redact, it says so once. The request goes on unchanged.
func (s *Server) checkFields(r *http.Request, body []byte) {
	for field, text := range jsonwalk.UnknownFields(body) {
		s.fields.mu.Lock()
		if s.fields.warned == nil || len(s.fields.clean) > maxFields {
			s.fields.clean = map[string]string{}
		}
		if s.fields.warned == nil {
			s.fields.warned = map[string]bool{}
		}
		known := s.fields.warned[field] || s.fields.clean[field] == text || len(s.fields.warned) > maxFields
		s.fields.mu.Unlock()
		if known {
			continue
		}
		found, err := s.engine.Find(text)
		if err != nil {
			s.logger.Error("could not check a field of the request", "err", err, "field", field, "path", r.URL.Path)
			continue
		}
		s.fields.mu.Lock()
		first := len(found) > 0 && !s.fields.warned[field]
		if first {
			s.fields.warned[field] = true
		} else if len(found) == 0 {
			s.fields.clean[field] = text
		}
		s.fields.mu.Unlock()
		if first {
			value := found[0].Type + " " + found[0].Value
			if len(value) > 80 {
				value = strings.ToValidUTF8(value[:80], "") + "..."
			}
			s.logger.Warn("a field this version does not know holds a value it would redact; it is sent as it is", "field", field, "found", value, "path", r.URL.Path)
		}
	}
}
