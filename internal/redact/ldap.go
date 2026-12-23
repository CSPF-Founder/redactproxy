package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Active Directory writes a domain as an LDAP name, one component per
// label: "CN=bob,OU=IT,DC=corp,DC=acmebank,DC=com". No detector sees a
// domain in it. This pass joins the DC components, tokenizes the domain
// they make, and puts back only the label that changed, so that the name
// keeps its structure: "DC=corp,DC=tok<hex>,DC=com".

const (
	ldapDC    = `[Dd][Cc](?:\\{0,2}=|%3[Dd])`
	ldapComma = `[ \t]*(?:\\{0,2},|%2[Cc])(?:[ \t]*|%20)`
)

var (
	ldapDomainRe = regexp.MustCompile(ldapDC + `[A-Za-z0-9-]+(?:` + ldapComma + ldapDC + `[A-Za-z0-9-]+)+`)
	ldapLabelRe  = regexp.MustCompile(ldapDC + `([A-Za-z0-9-]+)`)
	// ldapTokenRe is a domain placeholder as one component.
	ldapTokenRe = regexp.MustCompile(ldapDC + `(` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}|TOK[0-9A-F]{16})`)
)

func hasLDAPName(text string) bool {
	return containsAny(text, "DC=", "dc=", "Dc=", `DC\`, `dc\`, "DC%3", "dc%3")
}

// startsWord reports whether text[at] is not in the middle of a word:
// "abcDC=x" is no component. A URL escape before it ends no word.
func startsWord(text string, at int) bool {
	return at == 0 || !isAlnumByte(text[at-1]) && text[at-1] != '_' || afterEscape(text, at)
}

// tokenizeLDAPNames replaces the client's label in every LDAP domain name
// in text. kept is as for tokenizeEscapedDots.
func (e *Engine) tokenizeLDAPNames(text string) (result string, kept []string, err error) {
	var b strings.Builder
	last := 0
	for _, loc := range ldapDomainRe.FindAllStringIndex(text, -1) {
		if !startsWord(text, loc[0]) {
			continue
		}
		run := text[loc[0]:loc[1]]
		labels := ldapLabelRe.FindAllStringSubmatchIndex(run, -1)
		names := make([]string, len(labels))
		for i, m := range labels {
			names[i] = strings.ToLower(run[m[2]:m[3]])
		}
		plain := strings.Join(names, ".")
		out, k, err := e.tokenizeKept(plain)
		if err != nil {
			return "", nil, err
		}
		kept = append(kept, k...)
		if out == plain {
			continue
		}
		changed := strings.Split(out, ".")
		b.WriteString(text[last:loc[0]])
		last = loc[1]
		if len(changed) != len(names) {
			// Labels were folded into the placeholder because they give the
			// name away: no component can stand for it.
			whole, _, err := e.applyDetections(run, []Detection{simpleDetection(0, len(run), run, tokenstore.EntityCustomBlock)})
			if err != nil {
				return "", nil, err
			}
			b.WriteString(whole)
			continue
		}
		at := 0
		for i, m := range labels {
			if changed[i] == names[i] {
				continue
			}
			label := changed[i]
			if was := run[m[2]:m[3]]; was != strings.ToLower(was) && was == strings.ToUpper(was) {
				label = strings.ToUpper(label) // restored in capitals
			}
			b.WriteString(run[at:m[2]] + label)
			at = m[3]
		}
		b.WriteString(run[at:])
	}
	if last == 0 {
		return text, kept, nil
	}
	b.WriteString(text[last:])
	return b.String(), kept, nil
}

// detokenizeLDAPNames restores a domain placeholder that is a component of
// an LDAP name to the client's label alone. The domain pass would write
// the whole domain there: "DC=acmebank.com,DC=com".
func (e *Engine) detokenizeLDAPNames(text string, dbg *debuglog.Logger) string {
	var b strings.Builder
	last := 0
	for _, m := range ldapTokenRe.FindAllStringSubmatchIndex(text, -1) {
		if !startsWord(text, m[0]) {
			continue
		}
		tok := text[m[2]:m[3]]
		real, ok := e.store.LookupReal(strings.ToLower(tok))
		if !ok {
			continue
		}
		label, _, _ := strings.Cut(real, ".")
		if tok != strings.ToLower(tok) {
			label = strings.ToUpper(label)
		}
		dbg.Replacement("detokenize", "domain", label, tok)
		b.WriteString(text[last:m[2]] + label)
		last = m[3]
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}
