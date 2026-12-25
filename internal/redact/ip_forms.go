package redact

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// --- other spellings of an IPv4 address or network --------------------------

var (
	// shortCIDRRe is a network without its last number: "10.1.2/24".
	shortCIDRRe = regexp.MustCompile(`(?:^|[^\w./-])(\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})(?:[^\w./-]|[.]?$|[.][^\w])`)
	// encodedIPv4Re is an address with its dots encoded, as in a URL.
	encodedIPv4Re = regexp.MustCompile(`(?:^|[^\w%]|%[0-9A-Fa-f]{2})(\d{1,3})(%2[Ee])(\d{1,3})(%2[Ee])(\d{1,3})(%2[Ee])(\d{1,3})(?:\D|$)`)
	// ipv4RangeRe is nmap's form for many networks: "10.1.0-255.1-254".
	ipv4RangeRe = regexp.MustCompile(`(?:^|[^\w.-])((\d{1,3})\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?|\*))(?:[^\w.-]|[.]?$|[.][^\w])`)
)

// isPrivateStart reports whether a network starts like a private one. Of
// the forms here a version or a date can have the shape of the others.
func isPrivateStart(a, b int) bool {
	return a == 10 || a == 172 && b >= 16 && b <= 31 || a == 192 && b == 168
}

func ipv4Forms(text string) (out []Detection) {
	private := containsAny(text, "10.", "172.", "192.168.")
	if private && strings.Contains(text, "/") {
		for _, m := range shortCIDRRe.FindAllStringSubmatchIndex(text, -1) {
			network := text[m[2]:m[3]]
			addr, err := netip.ParseAddr(network + ".0")
			bits, _ := strconv.Atoi(text[m[4]:m[5]])
			if err != nil || bits < 8 || bits > 32 || !isPrivateStart(int(addr.As4()[0]), int(addr.As4()[1])) || isShortDate(network) {
				continue
			}
			out = append(out, simpleDetection(m[2], m[3], network, tokenstore.EntityIPNetwork))
		}
	}
	if strings.Contains(text, "%2E") || strings.Contains(text, "%2e") {
		for _, m := range encodedIPv4Re.FindAllStringSubmatchIndex(text, -1) {
			part := func(g int) string { return text[m[2*g]:m[2*g+1]] }
			addr, err := netip.ParseAddr(part(1) + "." + part(3) + "." + part(5) + "." + part(7))
			if err != nil || tokenstore.IsIPv4PlaceholderAddr(addr) || isReservedIP(addr) {
				continue
			}
			dot, host := part(2), part(7)
			out = append(out, Detection{
				Start: m[2], End: m[15],
				Lookups: []lookup{{Real: part(1) + "." + part(3) + "." + part(5), Type: tokenstore.EntityIPNetwork}},
				Format:  func(tokens []string) string { return strings.ReplaceAll(tokens[0]+"."+host, ".", dot) },
			})
		}
	}
	if private && strings.Contains(text, "-") {
		for _, m := range ipv4RangeRe.FindAllStringSubmatchIndex(text, -1) {
			if !strings.Contains(text[m[6]:m[9]], "-") {
				continue // one network: its address is found, and the range of hosts stays
			}
			first := func(g int) int { lo, _, _ := octets(text[m[2*g]:m[2*g+1]]); return lo }
			ok := isPrivateStart(first(2), first(3))
			for g := 2; g <= 5; g++ {
				lo, hi, valid := octets(text[m[2*g]:m[2*g+1]])
				ok = ok && valid && lo <= hi && hi <= 255
			}
			if ok {
				out = append(out, simpleDetection(m[2], m[3], text[m[2]:m[3]], tokenstore.EntityCustomBlock))
			}
		}
	}
	return out
}

func octets(s string) (lo, hi int, ok bool) {
	if s == "*" {
		return 0, 255, true
	}
	a, b, ranged := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, false
	}
	if !ranged {
		return lo, lo, true
	}
	hi, err = strconv.Atoi(b)
	return lo, hi, err == nil
}

// isShortDate reports whether three numbers are a date rather than a
// network: "10.12.24".
func isShortDate(s string) bool {
	p := strings.Split(s, ".")
	return len(p[1]) == 2 && len(p[2]) == 2 && p[1] <= "12" && p[2] >= "20" && p[2] <= "39"
}

// ipv4FormTokenRe is a network's placeholder in the forms above.
var ipv4FormTokenRe = regexp.MustCompile(`(?:198\.1[89]\.\d{1,3}|240\.\d{1,3}\.\d{1,3})/\d{1,2}|(?:198%2[Ee]1[89]%2[Ee]\d{1,3}|240%2[Ee]\d{1,3}%2[Ee]\d{1,3})%2[Ee]\d{1,3}`)

func (e *Engine) detokenizeIPv4Forms(text string, dbg *debuglog.Logger) string {
	if !strings.Contains(text, "/") && !strings.Contains(text, "%2") {
		return text
	}
	return replaceSpans(text, coreMatches(boundaryCore{re: ipv4FormTokenRe, end: true}, text), func(m string) string {
		dot, end := ".", strings.LastIndexByte(m, '/')
		if end < 0 {
			end = strings.LastIndexByte(m, '%')
			dot = m[end : end+3]
		}
		real, ok := e.store.LookupReal(strings.ReplaceAll(m[:end], dot, "."))
		if !ok {
			return m
		}
		real = strings.ReplaceAll(real, ".", dot) + m[end:]
		dbg.Replacement("detokenize", "ip_network", real, m)
		return real
	})
}

// --- IPv6 ---------------------------------------------------------------------

// shortIPv6 and expandedIPv6 are String and StringExpanded, which write the
// last part of "::ffff:a01:203" as an IPv4 address, without that.
func shortIPv6(a netip.Addr) string {
	if a.Is4In6() {
		b := a.As16()
		return fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
	}
	return a.String()
}

func expandedIPv6(a netip.Addr) string {
	if a.Is4In6() {
		b := a.As16()
		return fmt.Sprintf("0000:0000:0000:0000:0000:ffff:%02x%02x:%02x%02x", b[12], b[13], b[14], b[15])
	}
	return a.StringExpanded()
}

// writeIPv6Like writes addr the way like is written: short or in full, in
// small letters or capitals. Any other spelling gives the usual one.
func writeIPv6Like(addr netip.Addr, like string) string {
	was, err := netip.ParseAddr(like)
	if err != nil {
		return addr.String()
	}
	for _, write := range []func(netip.Addr) string{
		shortIPv6,
		expandedIPv6,
		func(a netip.Addr) string {
			b := a.As16()
			groups := make([]string, 8)
			for i := range groups {
				groups[i] = strconv.FormatUint(uint64(b[2*i])<<8|uint64(b[2*i+1]), 16)
			}
			return strings.Join(groups, ":")
		},
	} {
		switch s := write(was); like {
		case s:
			return write(addr)
		case strings.ToUpper(s):
			return strings.ToUpper(write(addr))
		}
	}
	return addr.String()
}

// ipv6HostLookup returns what to replace the last half of an address by.
// A device keeps it from network to network, and it can hold its MAC
// address. A short one ("::15") was given by hand and says nothing.
func ipv6HostLookup(b []byte) lookup {
	if strings.Trim(string(b[:6]), "\x00") == "" {
		return lookup{}
	}
	if b[3] == 0xff && b[4] == 0xfe {
		mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0]^2, b[1], b[2], b[5], b[6], b[7])
		if c, ok := canonicalMAC(mac); ok && !strings.HasPrefix(c, tokenstore.TokenMACPrefix) {
			return lookup{Real: c, Type: tokenstore.EntityMAC}
		}
	}
	host := formatIPv6Groups(b)
	if strings.HasPrefix(host, tokenstore.TokenIPv6HostPrefix) {
		return lookup{} // a placeholder in an address that is none
	}
	return lookup{Real: host, Type: tokenstore.EntityIPv6Host}
}

// ipv6HostToken is the last half made of a token: a MAC address's becomes
// what a device with that address would have.
func ipv6HostToken(token string) string {
	if mac, ok := strings.CutPrefix(token, tokenstore.TokenMACPrefix); ok && len(mac) == 8 {
		return "0000:00ff:fe" + mac[:2] + ":" + mac[3:5] + mac[6:]
	}
	if strings.HasPrefix(token, tokenstore.TokenIPv6HostPrefix) {
		return token
	}
	return "0:0:0:0" // known as something else, which has no place here; see realIPv6Host
}

// realIPv6Host is the real last half for that of a placeholder. One that is
// not known is the real one: short, or written by an older version.
func (e *Engine) realIPv6Host(b []byte) string {
	host := formatIPv6Groups(b)
	if strings.HasPrefix(host, tokenstore.TokenIPv6HostPrefix) {
		if real, ok := e.store.LookupReal(host); ok {
			return real
		}
	}
	if b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0xff && b[4] == 0xfe {
		if real, ok := e.store.LookupReal(fmt.Sprintf("%s%02x:%02x:%02x", tokenstore.TokenMACPrefix, b[5], b[6], b[7])); ok {
			var m [6]byte
			if _, err := fmt.Sscanf(real, "%02x:%02x:%02x:%02x:%02x:%02x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]); err == nil {
				return formatIPv6Groups([]byte{m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
			}
		}
	}
	return host
}
