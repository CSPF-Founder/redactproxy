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
func (e *Engine) settle(dets []Detection, known map[string]bool) (out []Detection, kept []string) {
	certain := make([]Detection, 0, len(dets))
	var open []Detection
	for _, d := range dets {
		if d.PreserveIfUnknown {
			token, ok := e.store.LookupToken(d.condition())
			if proven := ok && d.provenBy(token); !proven && !known[d.condition()] {
				open = append(open, d)
				continue
			}
		}
		certain = append(certain, d)
	}
	if len(open) == 0 {
		return dets, nil
	}
	// Only a match that wins its place is replaced and makes its value known.
	winners := resolveOverlaps(slices.Clone(certain))
	replaced := establishedBy(winners)
	domains := establishedBy(slices.DeleteFunc(winners, func(d Detection) bool { return !isWinDomainOrBlock(d.Lookups[0].Type) }))
	refused := map[string]bool{}
	for _, d := range open {
		real := d.condition()
		if known := replaced[real] && d.ofDomain == "" || domains[real]; !known {
			refused[d.settleKey()] = true
			if _, ok := e.store.LookupToken(real); !ok { // else it is known as something else, and stays that
				kept = append(kept, real)
			}
		}
	}
	if len(refused) == 0 {
		return dets, nil
	}
	// In the order given, which decides between two equal matches.
	out = make([]Detection, 0, len(dets))
	for _, d := range dets {
		if !d.PreserveIfUnknown || !refused[d.settleKey()] {
			out = append(out, d)
		}
	}
	return out, kept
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
		return `\` + d.ofDomain
	}
	return d.Lookups[0].Real
}

// provenBy reports whether token, which the condition of d has, makes d
// count: for a user name, that of a Windows domain or a block entry.
func (d Detection) provenBy(token string) bool {
	return d.ofDomain == "" || strings.HasPrefix(token, tokenstore.TokenWinDomainPrefix) || strings.HasPrefix(token, tokenstore.TokenCustomBlockPrefix)
}

func isWinDomainOrBlock(t tokenstore.EntityType) bool {
	return t == tokenstore.EntityWinDomain || t == tokenstore.EntityCustomBlock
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
