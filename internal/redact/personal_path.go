package redact

import (
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// SharePoint names a person's OneDrive after their address, with "_" for
// every "@" and ".": "/personal/jane_roe_acmebank_com/". Which "_" was the
// "@" is lost, so the name is a value of its own, replaced whole.

const personalHost = "sharepoint.com"

// personalPaths finds such names. Behind "/personal/" at the host they are
// certain. Anywhere else the same shape is a name in code, so it counts
// once that very name is known.
func personalPaths(text string) (out []Detection) {
	for from := 0; ; {
		i := strings.IndexByte(text[from:], '_')
		if i < 0 {
			return out
		}
		start, end := from+i, from+i
		for start > from && isPersonalByte(text[start-1]) {
			start--
		}
		for end < len(text) && isPersonalByte(text[end]) {
			end++
		}
		from = end
		if start > 0 && strings.IndexByte("@.", text[start-1]) >= 0 || end < len(text) && text[end] == '@' {
			continue
		}
		domain, ok := personalDomain(text[start:end])
		if !ok {
			continue
		}
		d := simpleDetection(start, end, text[start:end], tokenstore.EntityEmailLocal)
		d.written = domain
		d.PreserveIfUnknown = !isPersonalPath(text[:start])
		out = append(out, d)
	}
}

func isPersonalByte(c byte) bool { return isAlnumByte(c) || c == '_' || c == '-' }

// personalDomain returns the domain at the end of name, which has to have
// something in front of it.
func personalDomain(name string) (string, bool) {
	if len(name) > 200 || strings.Count(name, "_") < 2 {
		return "", false
	}
	name = strings.ToLower(name)
	if !knownTLDs[name[strings.LastIndexByte(name, '_')+1:]] {
		return "", false
	}
	parts, ok := splitDomain(strings.Join(strings.FieldsFunc(name, func(r rune) bool { return r == '_' }), "."))
	if !ok || parts.subdomainPrefix == "" || isReservedDomain(parts.registrable) {
		return "", false
	}
	return parts.registrable, true
}

// isPersonalPath reports whether before ends in the "/personal/" of a link
// to the host.
func isPersonalPath(before string) bool {
	before = strings.ToLower(before[max(0, len(before)-512):])
	if !strings.HasSuffix(before, "/personal/") && !strings.HasSuffix(before, `\personal\`) {
		return false
	}
	link := before[strings.LastIndexAny(before, " \t\r\n\"'`<>|")+1:]
	i := strings.LastIndex(link, personalHost)
	if i < 0 || i > 0 && strings.IndexByte("./\\@", link[i-1]) < 0 {
		return false
	}
	return strings.IndexByte("/\\:@", link[i+len(personalHost)]) >= 0
}
