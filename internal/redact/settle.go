package redact

import (
	"slices"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// settle decides the matches that count only once their value is known
// (see Detection.PreserveIfUnknown), before overlaps are resolved: one that
// does not count is dropped, and the match under it takes its place. Such a
// value is known if the store has it, if known holds it, or if another
// match of the same text is about to be replaced by it. kept returns the
// values left as they are: the result stays exact only while none of them
// becomes known (see Engine.anyKnownNow).
func (e *Engine) settle(dets []Detection, known map[string]bool) ([]Detection, []string) {
	dets, keptNames := e.settleNames(dets, known)
	out, kept := e.settleValues(dets, known)
	return out, append(kept, keptNames...)
}

func (e *Engine) settleValues(dets []Detection, known map[string]bool) (out []Detection, kept []string) {
	certain := make([]Detection, 0, len(dets))
	var open []Detection
	logins := false
	for _, d := range dets {
		logins = logins || d.loginOf != ""
		if d.PreserveIfUnknown {
			_, ok := e.store.LookupToken(d.condition())
			if d.ofDomain != "" {
				ok = e.isKnownDomain(d.ofDomain)
			}
			if !ok && !known[d.condition()] {
				open = append(open, d)
				continue
			}
		}
		certain = append(certain, d)
	}
	if len(open) == 0 && !logins {
		return dets, nil
	}
	domains := map[string]bool{} // in small letters
	for _, d := range certain {
		if t := d.Lookups[0].Type; t == tokenstore.EntityWinDomain || t == tokenstore.EntityCustomBlock {
			domains[strings.ToLower(d.Lookups[0].Real)] = true
		}
	}
	refused := map[string]bool{}
	if len(open) > 0 {
		// Only a match that wins its place is replaced and makes its value known.
		replaced := establishedBy(resolveOverlaps(slices.Clone(certain)))
		for _, d := range open {
			real := d.condition()
			switch {
			case d.ofDomain != "" && !domains[strings.ToLower(real)]:
				refused[d.settleKey()] = true
				kept = append(kept, d.settleKey())
			case d.ofDomain == "" && !replaced[real]:
				refused[real] = true
				kept = append(kept, real)
			}
		}
	}
	if len(refused) == 0 && !logins {
		return dets, nil
	}
	// In the order given, which decides between two equal matches.
	out = make([]Detection, 0, len(dets))
	unproven := map[string]bool{}
	for _, d := range dets {
		if d.PreserveIfUnknown && refused[d.settleKey()] {
			continue
		}
		if d.loginOf != "" {
			if domains[strings.ToLower(d.loginOf)] || known[d.loginOf] || e.isKnownDomain(d.loginOf) {
				d.Lookups = []lookup{{Real: d.Lookups[0].Real, Type: provenLogin[d.Lookups[0].Type]}}
			} else {
				if !unproven[d.loginOf] {
					unproven[d.loginOf] = true
					kept = append(kept, domainKey+d.loginOf)
				}
			}
		}
		out = append(out, d)
	}
	return out, kept
}

// provenLogin gives the types of a login's parts once it is proven.
var provenLogin = map[tokenstore.EntityType]tokenstore.EntityType{
	tokenstore.EntityWinDomainForm: tokenstore.EntityWinDomain, tokenstore.EntityWinUserForm: tokenstore.EntityWinUser,
}

// domainKey marks a kept value that has to become known as a domain; see
// isKnownDomain.
const domainKey = `\`

// isKnownDomain reports whether name is known as a Windows domain, by more
// than the form of a login, or as a block entry.
func (e *Engine) isKnownDomain(name string) bool {
	if _, _, typ := e.known.current(e.store); typ[anyCase+strings.ToLower(name)] == tokenstore.EntityWinDomain {
		return true
	}
	// An everyday word, which is not looked for, in its usual spellings.
	for _, spelling := range append(letterCases(name), name) {
		if t, ok := e.store.LabelOnlyType(spelling); ok && t == tokenstore.EntityWinDomain {
			return true
		}
		if token, ok := e.store.LookupToken(spelling); ok && strings.HasPrefix(token, tokenstore.TokenCustomBlockPrefix) {
			return true
		}
	}
	return false
}

// condition is the value that has to be known for d to count.
func (d Detection) condition() string {
	if d.ofDomain != "" {
		return d.ofDomain
	}
	return d.Lookups[0].Real
}

// settleKey tells a match that needs a domain from one that needs the same
// value as anything.
func (d Detection) settleKey() string {
	if d.ofDomain != "" {
		return domainKey + d.ofDomain
	}
	return d.Lookups[0].Real
}

// establishedBy returns the real values dets make known by being replaced.
func establishedBy(dets []Detection) map[string]bool {
	out := map[string]bool{}
	for _, d := range dets {
		for _, lk := range d.Lookups {
			out[lk.Real] = true
		}
	}
	return out
}
