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
	found, _, err := e.findIn(strings.ToValidUTF8(text, " "), nil, true)
	return found, err
}

// findIn is Find for valid UTF-8. established holds values that count as
// known though they are not in the store yet, encoded says to look inside
// base64 too, and kept returns the values left out for not being known.
func (e *Engine) findIn(text string, established map[string]bool, encoded bool) (out []Found, kept []string, err error) {
	dets, err := e.allDetections(text)
	if err != nil {
		return nil, nil, err
	}
	var backstop []Detection
	for _, d := range *e.detectors.Load() {
		if b, ok := d.(domainBackstop); ok {
			backstop = append(backstop, b.backstopDetections(text)...)
		}
	}
	dets = append(dets, e.filterAllowed(backstop, text)...)
	dets = e.filterAlreadyTokenized(dets, text)
	if encoded {
		hits, unknown, err := e.findBase64(text, dets)
		if err != nil {
			return nil, nil, err
		}
		kept = unknown
		for _, h := range hits {
			for _, s := range h.run.spans()[:1] {
				out = append(out, Found{Type: h.first.Type + " in base64", Value: text[s[0]:s[1]]})
			}
		}
	}
	dets = resolveOverlaps(dets)
	var spans [][2]int
	for _, d := range dets {
		if d.PreserveIfUnknown {
			if _, known := e.store.LookupToken(d.Lookups[0].Real); !known && !established[d.Lookups[0].Real] {
				kept = append(kept, d.Lookups[0].Real)
				continue
			}
		}
		out = append(out, Found{Type: string(d.Lookups[0].Type), Value: text[d.Start:d.End]})
		spans = append(spans, [2]int{d.Start, d.End})
	}
	// LDAP names, a pass of their own as well.
	if hasLDAPName(text) {
		for _, loc := range ldapDomainRe.FindAllStringIndex(text, -1) {
			run := text[loc[0]:loc[1]]
			if !startsWord(text, loc[0]) {
				continue
			}
			var names []string
			for _, m := range ldapLabelRe.FindAllStringSubmatch(run, -1) {
				names = append(names, strings.ToLower(m[1]))
			}
			in, unknown, err := e.findIn(strings.Join(names, "."), established, false)
			if err != nil {
				return nil, nil, err
			}
			kept = append(kept, unknown...)
			if len(in) > 0 {
				out = append(out, Found{Type: in[0].Type, Value: run})
			}
		}
	}
	// Names with escaped dots, which Tokenize handles in a pass of its own.
	if hasDotForm(text) {
		for _, loc := range escapedDotsRe.FindAllStringIndex(text, -1) {
			run := text[loc[0]:loc[1]]
			if !hasDotForm(run) || slices.ContainsFunc(spans, func(s [2]int) bool { return s[0] < loc[1] && loc[0] < s[1] }) {
				continue
			}
			plain, _ := splitDots(run)
			in, unknown, err := e.findIn(plain, established, false)
			if err != nil {
				return nil, nil, err
			}
			kept = append(kept, unknown...)
			if len(in) > 0 {
				if at := emailNameRe.FindStringIndex(text[max(0, loc[0]-100):loc[0]]); at != nil {
					run = text[max(0, loc[0]-100)+at[0] : loc[1]] // "jane\.roe@" in front of it
				}
				out = append(out, Found{Type: in[0].Type, Value: run})
			}
		}
	}
	return out, kept, nil
}
