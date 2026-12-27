package redact

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Some forms of an address say too little on their own: "10_1_2_3" is as
// well a version or a row of numbers. They count once the network is known
// (see Detection.PreserveIfUnknown). What finds them on the way out also
// finds their placeholders on the way back, so both see the same ones.

// joinedAddress is an address with underscores in a text.
type joinedAddress struct {
	start, end    int
	network, host string // "10.1.2" and "3"
}

// underscoreAddresses returns the addresses written as "10_1_2_3" in text.
// They may stand in a longer name ("scan_10_1_2_3.txt"), but not in a longer
// row of numbers ("2024_10_1_2_3", "10_1_2_3_4_5") or after a word for a
// version.
func underscoreAddresses(text string) (out []joinedAddress) {
	for from := 0; ; {
		i := strings.IndexByte(text[from:], '_')
		if i < 0 {
			return out
		}
		first := from + i // the first "_" of an address
		from = first + 1
		start := digitsBefore(text, first)
		if first == start || first-start > 3 || from == len(text) || !isDigitByte(text[from]) {
			continue
		}
		var parts [4]string
		parts[0] = text[start:first]
		end, ok := first, true
		for g := 1; g < 4 && ok; g++ {
			if ok = end < len(text) && text[end] == '_'; ok {
				next := digitsAfter(text, end+1)
				parts[g] = text[end+1 : next]
				end = next
			}
		}
		for _, p := range parts {
			ok = ok && isOctet(p)
		}
		if ok && endsJoined(text, end) && startsJoined(text, start) {
			out = append(out, joinedAddress{start, end, parts[0] + "." + parts[1] + "." + parts[2], parts[3]})
			from = end
		}
	}
}

// gluedAddresses returns the addresses with sep, "." or "-", that ipv4Re does
// not see: joined to a word ("host10.1.2.3"), or with dashes anywhere
// ("scan_10-1-2-3.xml").
func gluedAddresses(text string, sep byte) (out []joinedAddress) {
	for from := 0; ; {
		i := strings.IndexByte(text[from:], sep)
		if i < 0 {
			return out
		}
		first := from + i
		from = first + 1
		if from == len(text) || !isDigitByte(text[from]) || first == 0 || !isDigitByte(text[first-1]) {
			continue
		}
		start := digitsBefore(text[max(0, first-4):], min(4, first)) + max(0, first-4)
		if sep == '.' && (start == 0 || !isASCIILetter(text[start-1])) {
			continue
		}
		parts, end, ok := []string{text[start:first]}, first, true
		for len(parts) < 4 && ok {
			if ok = end+1 < len(text) && text[end] == sep; ok {
				next := digitsAfter(text[:min(len(text), end+5)], end+1)
				parts = append(parts, text[end+1:next])
				end = next
			}
		}
		if !ok || !isOctet(parts[0]) || !isOctet(parts[1]) || !isOctet(parts[2]) || !isOctet(parts[3]) {
			continue
		}
		if end < len(text) && (isAlnumByte(text[end]) && !startsWithScheme(text[end:]) || text[end] == '-' && sep == '-' && end+1 < len(text) && isDigitByte(text[end+1])) || !endsJoined(text, end) {
			continue
		}
		if start > 0 && (sep == '-' && text[start-1] == '-' && start > 1 && isDigitByte(text[start-2]) || joinedVersionWordRe.MatchString(text[max(0, start-12):start]) || gluedVersionWordRe.MatchString(text[max(0, start-12):start])) {
			continue
		}
		out = append(out, joinedAddress{start, end, parts[0] + "." + parts[1] + "." + parts[2], parts[3]})
		from = end
	}
}

var gluedVersionWordRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:v|r|rc|ver|version|release|firmware|fw)$`)

func digitsBefore(text string, i int) int {
	for i > 0 && isDigitByte(text[i-1]) {
		i--
	}
	return i
}

func digitsAfter(text string, i int) int {
	for i < len(text) && isDigitByte(text[i]) {
		i++
	}
	return i
}

// isOctet reports whether s is a number of an address, as it is usually
// written: without leading zeros.
func isOctet(s string) bool {
	return len(s) == 1 && isDigitByte(s[0]) || (len(s) == 2 || len(s) == 3 && s <= "255") && s[0] != '0'
}

var joinedVersionWordRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:v|ver|version|release|firmware|fw)[_-]$`)

// startsJoined reports whether an address with underscores may start at i.
func startsJoined(text string, i int) bool {
	if i == 0 {
		return true
	}
	if isAlnumByte(text[i-1]) {
		return afterEscape(text, i)
	}
	if text[i-1] != '_' && text[i-1] != '-' && text[i-1] != '.' {
		return true
	}
	if joinedVersionWordRe.MatchString(text[max(0, i-12):i]) {
		return false
	}
	n := digitsBefore(text, i-1)
	if n == i-1 || text[i-1] == '-' {
		return true
	}
	// A number before it. One that ends a longer value, or its placeholder,
	// does not count: "00:50:56:a1:b2:33_10_1_2_3".
	if n == 0 || text[n-1] == '_' {
		return false // no placeholder ends like that; most rows of numbers do
	}
	return text[n-1] == ':' || isAlnumByte(text[n-1]) || afterPlaceholder(text, i-1)
}

// endsJoined reports whether an address with underscores may end at i. A
// further number may be the size of its network, a port or a date.
func endsJoined(text string, i int) bool {
	if i == len(text) {
		return true
	}
	if isAlnumByte(text[i]) {
		return startsWithScheme(text[i:])
	}
	if text[i] == '.' {
		return i+1 == len(text) || !isDigitByte(text[i+1])
	}
	if text[i] != '_' {
		return true
	}
	end := digitsAfter(text, i+1)
	n := end - i - 1
	if n == 0 || n > 3 {
		return true
	}
	if end < len(text) {
		if isAlnumByte(text[end]) || text[end] == ':' || (text[end] == '.' || text[end] == '-') && end+1 < len(text) && isDigitByte(text[end+1]) {
			return true // no number of its own: "10_1_2_3_00:50:56:..."
		}
		if text[end] == '_' && end+1 < len(text) && isDigitByte(text[end+1]) {
			return false
		}
	}
	size := text[i+1 : end]
	return n == 3 || n == 2 && size >= "10" && size <= "32" || size == "8" || size == "9"
}

func underscoreDetections(text string) (out []Detection) {
	for _, a := range underscoreAddresses(text) {
		if d, ok := ifNetworkKnown(a.start, a.end, a.network, a.host); ok {
			d.Format = func(tokens []string) string { return strings.ReplaceAll(tokens[0], ".", "_") + "_" + a.host }
			out = append(out, d)
		}
	}
	for _, sep := range []string{".", "-"} {
		for _, a := range gluedAddresses(text, sep[0]) {
			if d, ok := ifNetworkKnown(a.start, a.end, a.network, a.host); ok {
				d.Format = func(tokens []string) string { return strings.ReplaceAll(tokens[0], ".", sep) + sep + a.host }
				out = append(out, d)
			}
		}
	}
	return out
}

// ifNetworkKnown is a match that counts only once its network is known.
func ifNetworkKnown(start, end int, network, host string) (Detection, bool) {
	addr, err := netip.ParseAddr(network + "." + host)
	if err != nil || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
		return Detection{}, false
	}
	d := simpleDetection(start, end, network, tokenstore.EntityIPNetwork)
	d.PreserveIfUnknown = true
	return d, true
}

// escapeBefore is an escape or color code in front of a placeholder, whose
// last letter would look like part of it if cut off from the rest.
const escapeBefore = `(?:(?:\x1b|\\+(?:u001[bB]|x1[bB]|033|e))\[[0-9;]*|[\\%]+)?`

// underscoreTokenRe is such a placeholder with what decides whether it is
// one, for KeepWholeSpans.
var underscoreTokenRe = regexp.MustCompile(escapeBefore + `[0-9A-Za-z]*_?(?:198_1[89]_\d{1,3}|240_\d{1,3}_\d{1,3})_\d{1,3}(?:_\d+)*`)

func (e *Engine) detokenizeKnownForms(text string, dbg *debuglog.Logger) string {
	if strings.Contains(text, "198_1") || strings.Contains(text, "240_") {
		text = e.restoreNetworks(text, inTextAndView(text, underscoreAddresses), dbg, func(network, host string) string {
			return strings.ReplaceAll(network, ".", "_") + "_" + host
		})
	}
	for _, sep := range []string{".", "-"} {
		if strings.Contains(text, "198"+sep) || strings.Contains(text, "240"+sep) {
			glued := func(text string) []joinedAddress { return gluedAddresses(text, sep[0]) }
			text = e.restoreNetworks(text, inTextAndView(text, glued), dbg, func(network, host string) string {
				return strings.ReplaceAll(network, ".", sep) + sep + host
			})
		}
	}
	if !strings.Contains(text, "198.") && !strings.Contains(text, "240.") {
		return text
	}
	return e.restoreNetworks(text, inTextAndView(text, reverseZones), dbg, func(network, _ string) string { return reversed(network) })
}

// inTextAndView runs find on text and on its unescaped view, as the
// detectors are: in "%2210_1_2_3" only the view shows where the address
// starts. Two may overlap; the one with a known network counts.
func inTextAndView(text string, find func(string) []joinedAddress) []joinedAddress {
	found := find(text)
	view, at, ok := unescapedView(text)
	if !ok {
		return found
	}
	for _, a := range find(view) {
		written := view[a.start:a.end]
		if a.start, a.end = at[a.start], at[a.end]; text[a.start:a.end] == written {
			found = append(found, a)
		}
	}
	slices.SortStableFunc(found, func(a, b joinedAddress) int { return a.start - b.start })
	return found
}

// restoreNetworks replaces those of found whose network is a placeholder.
func (e *Engine) restoreNetworks(text string, found []joinedAddress, dbg *debuglog.Logger, write func(network, host string) string) string {
	var sb strings.Builder
	last := 0
	for _, a := range found {
		if addr, err := netip.ParseAddr(a.network + ".0"); err != nil || !tokenstore.IsIPv4PlaceholderAddr(addr) {
			continue
		}
		network, ok := e.store.LookupReal(a.network)
		if !ok || a.start < last {
			continue
		}
		real := write(network, a.host)
		dbg.Replacement("detokenize", "ip_network", real, text[a.start:a.end])
		sb.WriteString(text[last:a.start] + real)
		last = a.end
	}
	return sb.String() + text[last:]
}

// reverseZoneRe is the reverse DNS zone of a /24: "2.1.10.in-addr.arpa".
var reverseZoneRe = regexp.MustCompile(`(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?i:\.in-addr\.arpa)`)

// reverseZones returns the networks named by their reverse zones in text;
// start and end are those of the numbers alone. The full name of an address
// ("3.2.1.10.in-addr.arpa") is none.
func reverseZones(text string) (out []joinedAddress) {
	if !strings.Contains(text, ".in-addr.") && !strings.Contains(text, ".IN-ADDR.") {
		return nil
	}
	for _, m := range reverseZoneRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if start > 0 && (isAlnumByte(text[start-1]) && !afterEscape(text, start) || text[start-1] == '.' && digitsBefore(text, start-1) < start-1) ||
			end < len(text) && (isAlnumByte(text[end]) || text[end] == '-') {
			continue
		}
		a, b, c := text[m[6]:m[7]], text[m[4]:m[5]], text[m[2]:m[3]]
		if isOctet(a) && isOctet(b) && isOctet(c) {
			out = append(out, joinedAddress{start, m[7], a + "." + b + "." + c, "0"})
		}
	}
	return out
}

// reversed writes a network the way its zone does.
func reversed(network string) string {
	p := strings.Split(network, ".")
	slices.Reverse(p)
	return strings.Join(p, ".")
}

func reverseZoneDetections(text string) (out []Detection) {
	for _, z := range reverseZones(text) {
		if d, ok := ifNetworkKnown(z.start, z.end, z.network, z.host); ok {
			d.Format = func(tokens []string) string { return reversed(tokens[0]) }
			d.written = z.network + "." + z.host
			out = append(out, d)
		}
	}
	return out
}

// reverseZoneTokenRe is such a placeholder with the number that may stand
// before it, for KeepWholeSpans.
var reverseZoneTokenRe = regexp.MustCompile(escapeBefore + `[0-9A-Za-z]*\.?(?:\d{1,3}\.1[89]\.198|\d{1,3}\.\d{1,3}\.240)(?i:\.in-addr\.arpa)`)
