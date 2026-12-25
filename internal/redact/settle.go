package redact

import "slices"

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
			if _, ok := e.store.LookupToken(d.Lookups[0].Real); !ok && !known[d.Lookups[0].Real] {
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
	replaced := establishedBy(resolveOverlaps(slices.Clone(certain)))
	refused := map[string]bool{}
	for _, d := range open {
		real := d.Lookups[0].Real
		if !replaced[real] {
			refused[real] = true
			kept = append(kept, real)
		}
	}
	if len(refused) == 0 {
		return dets, nil
	}
	// In the order given, which decides between two equal matches.
	out = make([]Detection, 0, len(dets))
	for _, d := range dets {
		if !d.PreserveIfUnknown || !refused[d.Lookups[0].Real] {
			out = append(out, d)
		}
	}
	return out, kept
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
