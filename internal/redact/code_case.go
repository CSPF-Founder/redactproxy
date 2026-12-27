package redact

import (
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// A domain is stored in small letters, and comes back that way: letter case
// makes no difference in one. In code it does, and "currentTarget.id" has the
// form of a domain too. Such a name keeps its case: each spelling with
// capitals has a placeholder of its own.

// hostEndings are endings that are a domain's far more often than a member's
// in code. There all spellings share one placeholder.
var hostEndings = wordSet(`com net org edu gov mil int local corp lan internal intranet arpa uk de fr in eu nl ch jp au ca at be br cn cz dk es fi gr hu ie il it kr mx no nz pl pt ro ru se sg tr ua us za`)

// brandEndings are used by companies and by code. There a name counts as code
// if its ending has a capital, or it starts with a small letter.
var brandEndings = wordSet(`io ai app dev co me tv cloud tech online site store shop bank xyz biz gg so sh ly to`)

// casedCodeName returns the registrable part of a domain as it is written, if
// it has capitals and may be a name in code, and "" if not. All in capitals it
// is a host or a Kerberos realm.
func casedCodeName(written, registrable, suffix string) string {
	if len(written) < len(registrable) || strings.Contains(suffix, ".") || hostEndings[suffix] {
		return ""
	}
	cased := written[len(written)-len(registrable):]
	if written == strings.ToLower(written) || cased == strings.ToUpper(cased) || !strings.EqualFold(cased, registrable) || len(strings.ToLower(written)) != len(written) {
		return ""
	}
	if ending := cased[len(cased)-len(suffix):]; brandEndings[suffix] && ending == suffix && isASCIIUpper(cased[0]) {
		return ""
	}
	return cased
}

// writtenCase gives a name that casedCodeName found its own placeholder, which
// brings it back as it is written. The domain in small letters is stored as
// well, so that whatever asks for it finds it.
func (e *Engine) writtenCase(d Detection, text string) Detection {
	if d.cased == "" || len(d.Lookups) != 1 || d.Lookups[0].Type != tokenstore.EntityDomain || !strings.HasSuffix(text[d.Start:d.End], d.cased) ||
		strings.HasSuffix(text[:d.Start], "//") { // the host of a link
		return d
	}
	if token, ok := e.store.LookupToken(d.Lookups[0].Real); ok && !ownDomainTokenLabelRe.MatchString(token) {
		return d // a block entry, for example
	}
	prefix := text[d.Start : d.End-len(d.cased)]
	ending := d.cased[strings.LastIndexByte(d.cased, '.'):]
	d.Lookups = []lookup{{Real: d.cased, Type: tokenstore.EntityDomain}, d.Lookups[0]}
	d.Format = func(tokens []string) string {
		if !ownDomainTokenLabelRe.MatchString(tokens[0]) {
			return prefix + tokens[0]
		}
		return prefix + tokens[0] + ending
	}
	return d
}
