package redact

import (
	"regexp"
	"slices"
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
	// OpenSSL writes "DC = acme, DC = com", and in its old form
	// "/DC=com/DC=acme". Other tools, nmap's among them, write the name in
	// full: "/domainComponent=acme/domainComponent=com". With spaces only in capitals: "dc = x, dc = y" is
	// code.
	ldapDC    = `(?:[Dd][Cc](?:\\{0,2}=|%3[Dd])|DC = |[Dd]omainComponent(?: = |=))`
	ldapComma = `[ \t]*(?:\\{0,2}[,/+]|%2[Cc])(?:[ \t]*|%20)`
)

var (
	ldapDomainRe = regexp.MustCompile(ldapDC + `[A-Za-z0-9-]+(?:` + ldapComma + ldapDC + `[A-Za-z0-9-]+)+`)
	ldapLabelRe  = regexp.MustCompile(ldapDC + `([A-Za-z0-9-]+)`)
	// ldapTokenRe is a domain placeholder as one component.
	ldapTokenRe = regexp.MustCompile(ldapDC + `(` + regexp.QuoteMeta(tokenstore.TokenDomainPrefix) + `[0-9a-f]{16}|TOK[0-9A-F]{16})`)
)

func hasLDAPName(text string) bool {
	return containsAny(text, "DC=", "dc=", "Dc=", `DC\`, `dc\`, "DC%3", "dc%3", "DC = ", "omainComponent")
}

// ldapNames returns the labels of an LDAP domain name and where they stand
// in it, the most general last. A certificate may have them the other way
// round, "DC=com, DC=acme"; reversed is set then.
func ldapNames(run string) (names []string, at [][2]int, reversed bool) {
	for _, m := range ldapLabelRe.FindAllStringSubmatchIndex(run, -1) {
		names = append(names, strings.ToLower(run[m[2]:m[3]]))
		at = append(at, [2]int{m[2], m[3]})
	}
	isDomain := func() bool {
		_, _, ok := domainReplacement(strings.Join(names, "."))
		return ok
	}
	if !isDomain() {
		slices.Reverse(names)
		if reversed = isDomain(); reversed {
			slices.Reverse(at)
		} else {
			slices.Reverse(names)
		}
	}
	return names, at, reversed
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
		names, labels, reversed := ldapNames(run)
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
		// With fewer labels, some were folded into the placeholder because
		// they give the name away: no component can stand for it.
		opaque := len(changed) != len(names)
		if !opaque {
			changed, k, opaque, err = e.labelsAsWritten(run, names, changed, labels)
			if err != nil {
				return "", nil, err
			}
			kept = append(kept, k...)
		}
		if opaque {
			whole, err := e.applyDetections(run, []Detection{labelledDetection(0, len(run), run, "domain")})
			if err != nil {
				return "", nil, err
			}
			b.WriteString(whole)
			continue
		}
		if reversed { // back to the order they are written in
			slices.Reverse(names)
			slices.Reverse(labels)
			slices.Reverse(changed)
		}
		at := 0
		for i, m := range labels {
			if changed[i] == names[i] {
				continue
			}
			b.WriteString(run[at:m[0]] + changed[i])
			at = m[1]
		}
		b.WriteString(run[at:])
	}
	if last == 0 {
		return text, kept, nil
	}
	b.WriteString(text[last:])
	return b.String(), kept, nil
}

// labelsAsWritten returns changed, the labels of names with placeholders, for
// the letter case they have in run. A domain's placeholder is written in
// capitals for a label in capitals, and restored so. No other one is: a name
// known as a Windows domain or at a provider has a placeholder for each
// spelling, so that of the name as it is written is taken. opaque is set if
// there is none.
func (e *Engine) labelsAsWritten(run string, names, changed []string, at [][2]int) (out, kept []string, opaque bool, err error) {
	out = slices.Clone(changed)
	written := make([]string, len(names))
	for i, m := range at {
		written[i] = run[m[0]:m[1]]
	}
	var again []string // the labels of the name as it is written
	for i, was := range written {
		switch {
		case changed[i] == names[i] || was == names[i]:
		case ownDomainTokenLabelRe.MatchString(changed[i]):
			if was == strings.ToUpper(was) {
				out[i] = strings.ToUpper(changed[i])
			}
		default:
			if again == nil {
				text, k, err := e.tokenizeKept(strings.Join(written, "."))
				if err != nil {
					return nil, nil, false, err
				}
				again, kept = strings.Split(text, "."), k
			}
			if len(again) != len(names) || again[i] == was {
				return nil, kept, true, nil
			}
			out[i] = again[i]
		}
	}
	return out, kept, false, nil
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
