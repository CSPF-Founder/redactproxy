package redact

import (
	"regexp"
	"slices"
	"strings"
)

// Found is one value Find reports.
type Found struct {
	Type  string // the entity type: "domain", "ip_network", "custom_block", ...
	Value string // as written in the text
}

// emailNameRe is an email's name, dots escaped or not, before its domain.
var emailNameRe = regexp.MustCompile(`(?:[A-Za-z0-9._%+-]|\\{1,2}[.+])+@$`)

// Find reports what Tokenize would replace in text, changing nothing and
// minting nothing. It is for text the proxy must not rewrite but should
// not send with client data in it; see the proxy's check of the system
// prompt. Values Tokenize leaves readable unless known (see
// Detection.PreserveIfUnknown) count only when they are known.
func (e *Engine) Find(text string) ([]Found, error) {
	text = strings.ToValidUTF8(text, " ")
	dets, err := e.allDetections(text)
	if err != nil {
		return nil, err
	}
	var backstop []Detection
	for _, d := range *e.detectors.Load() {
		if b, ok := d.(domainBackstop); ok {
			backstop = append(backstop, b.backstopDetections(text)...)
		}
	}
	dets = append(dets, e.filterAllowed(backstop, text)...)
	dets = resolveOverlaps(e.filterAlreadyTokenized(dets, text))
	var out []Found
	var spans [][2]int
	for _, d := range dets {
		if d.PreserveIfUnknown {
			if _, known := e.store.LookupToken(d.Lookups[0].Real); !known {
				continue
			}
		}
		out = append(out, Found{Type: string(d.Lookups[0].Type), Value: text[d.Start:d.End]})
		spans = append(spans, [2]int{d.Start, d.End})
	}
	// Names with escaped dots, which Tokenize handles in a pass of its own.
	if strings.Contains(text, `\.`) {
		for _, loc := range escapedDotsRe.FindAllStringIndex(text, -1) {
			run := text[loc[0]:loc[1]]
			if strings.IndexByte(run, '\\') < 0 || slices.ContainsFunc(spans, func(s [2]int) bool { return s[0] < loc[1] && loc[0] < s[1] }) {
				continue
			}
			plain, _ := splitDotEscapes(run)
			in, err := e.Find(plain)
			if err != nil {
				return nil, err
			}
			if len(in) > 0 {
				if at := emailNameRe.FindStringIndex(text[max(0, loc[0]-100):loc[0]]); at != nil {
					run = text[max(0, loc[0]-100)+at[0] : loc[1]] // "jane\.roe@" in front of it
				}
				out = append(out, Found{Type: in[0].Type, Value: run})
			}
		}
	}
	return out, nil
}
