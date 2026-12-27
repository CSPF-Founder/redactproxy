package redact

import (
	"regexp"
	"slices"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Some matches count once their name belongs to a value that is known: the
// "acmebank" in "acmebank.sharepoint.com" once "acmebank.com" is. As with
// Detection.PreserveIfUnknown, known means in the store, or replaced
// elsewhere in the same text.

type needKind byte

const (
	needDomain needKind = 'd' // a domain with this first label
	needMail   needKind = 'm' // an email address of this name
	needUser   needKind = 'u' // a user of this name, or an address
	needHost   needKind = 'h' // this very domain
)

// need is the name a match needs. A match that stays without it as well has
// orElse set.
type need struct {
	kind   needKind
	names  []string // in small letters; the first that is known counts
	orElse bool
	// address is set on a name that has a mail host behind it.
	address bool
	// host is the dotted name around it, and hostAt where in it the match
	// starts; see hostAround. In a host that is replaced it is a part of that.
	host   string
	hostAt int
}

// needKey starts a kept value that is a kind and a name.
const needKey = "\x01"

// owners holds the values of one text by the names they give.
type owners map[string]string

func (o owners) add(real string, typ tokenstore.EntityType) {
	if typ == tokenstore.EntityDomain {
		name, _, _ := strings.Cut(real, ".")
		o.put(needDomain, name, real)
		o.put(needHost, real, real)
	}
	if at := strings.LastIndexByte(real, '@'); typ == tokenstore.EntityEmailLocal && at >= 0 {
		o.put(needMail, real[:at], real)
	}
	if typ == tokenstore.EntityWinUser {
		o.put(needUser, strings.ToLower(real), real)
	}
}

func (o owners) put(kind needKind, name, real string) {
	if key := string(kind) + name; o[key] == "" {
		o[key] = real
	}
}

// ownerOf returns the known value name belongs to.
func (e *Engine) ownerOf(kind needKind, name string, inText owners) (string, bool) {
	if kind == needUser {
		if _, _, typ := e.known.current(e.store); typ[anyCase+name] == tokenstore.EntityWinUser {
			return name, true
		}
		for _, spelling := range letterCases(name) {
			if t, ok := e.store.LabelOnlyType(spelling); ok && t == tokenstore.EntityWinUser {
				return spelling, true
			}
		}
		if real, ok := inText[string(needUser)+name]; ok {
			return real, true
		}
		kind = needMail
	}
	allowed := e.allowPatterns.Load()
	if kind == needHost {
		_, ok := e.store.LookupToken(name)
		return name, (ok || inText[string(needHost)+name] != "") && !allowed.matches(name, tokenstore.EntityDomain)
	}
	if kind == needDomain && e.isAllowedTenant(name) {
		return "", false
	}
	stored, typ := e.store.DomainsNamed, tokenstore.EntityDomain
	if kind == needMail {
		stored, typ = e.store.AddressesOf, tokenstore.EntityEmailLocal
	}
	for _, real := range stored(name) {
		if !allowed.matches(real, typ) && (kind != needMail || !e.isAllowedHost(real[strings.LastIndexByte(real, '@')+1:])) {
			return real, true
		}
	}
	real, ok := inText[string(kind)+name]
	return real, ok
}

// isAllowedHost reports whether the allow list has host or the domain it is
// under, other than for being a mail provider.
func (e *Engine) isAllowedHost(host string) bool {
	host = strings.TrimSpace(host)
	if isConsumerMail[host] {
		return false
	}
	set := e.allowPatterns.Load()
	repl, _, ok := domainReplacement(host)
	return set.hosts[host] || set.matches(host, tokenstore.EntityDomain) || ok && set.matches(repl.registrable, tokenstore.EntityDomain)
}

// settleNames decides the matches with a need. kept is as for settle.
func (e *Engine) settleNames(dets []Detection, known map[string]bool) (out []Detection, kept []string) {
	first := -1
	for i, d := range dets {
		if d.need != nil {
			first = i
			break
		}
	}
	if first < 0 {
		return dets, nil
	}
	inText := owners{}
	certain := make([]Detection, 0, len(dets))
	for _, d := range dets {
		if !d.PreserveIfUnknown && (d.need == nil || d.need.orElse) {
			certain = append(certain, d)
		}
	}
	for _, d := range resolveOverlaps(certain) {
		for _, lk := range d.Lookups {
			inText.add(lk.Real, lk.Type)
		}
	}
	for real := range known {
		if strings.Contains(real, "@") {
			inText.add(real, tokenstore.EntityEmailLocal)
		} else if strings.Contains(real, ".") {
			inText.add(real, tokenstore.EntityDomain)
		}
	}
	out = append(make([]Detection, 0, len(dets)), dets[:first]...)
	seen := map[string]bool{}
	for _, d := range dets[first:] {
		if d.need == nil {
			out = append(out, d)
			continue
		}
		found := false
		for _, name := range d.need.names {
			if real, ok := e.ownerOf(d.need.kind, name, inText); ok {
				d, found = d.with(name, real), true
				break
			}
			if key := needKey + string(d.need.kind) + name; !seen[key] {
				seen[key] = true
				kept = append(kept, key)
			}
		}
		if found && d.need.host != "" && e.isInHiddenHost(d.need.host, d.need.hostAt, d.need.hostAt+d.End-d.Start) {
			continue
		}
		if found || d.need.orElse {
			out = append(out, d)
		}
	}
	return out, kept
}

// needMetNow reports whether a kept value starting with needKey is known now.
func (e *Engine) needMetNow(key string) bool {
	_, ok := e.ownerOf(needKind(key[0]), key[1:], nil)
	return ok
}

// with returns d as it is once name is known, as a part of real.
func (d Detection) with(name, real string) Detection {
	if d.need.kind == needUser || d.need.kind == needHost {
		return d
	}
	if d.need.kind == needMail {
		// The name of the address has the address's placeholder. In another
		// letter case it has its own, so that it comes back as it was; an
		// address is stored in small letters.
		if d.need.address || d.Lookups[0].Real == name {
			d.Lookups = []lookup{{Real: real, Type: tokenstore.EntityEmailLocal}}
		}
		return d
	}
	return d.withTenantHidden(name)
}

// --- the hash of a user -----------------------------------------------------

// userBeforeRe is a name at the end of a text.
var userBeforeRe = regexp.MustCompile(`(?:^|[^\w.$-])([A-Za-z][\w.$-]{1,63})$`)

// userHashes finds what is a password's hash if the name before it is a
// user's, and a checksum if not.
func userHashes(text string) (out []Detection) {
	const digits = 32
	for from := 0; ; {
		i := strings.IndexByte(text[from:], ':')
		if i < 0 {
			return out
		}
		start := from + i + 1
		from = start
		end := start + digits
		if end > len(text) || !isHex(text[start:end]) || end < len(text) && isAlnumByte(text[end]) {
			continue
		}
		before := text[max(0, start-66) : start-1]
		m := userBeforeRe.FindStringSubmatch(before)
		if m == nil || len(m[0]) == len(before) && len(before) < start-1 {
			continue // no name, or one that is longer
		}
		d := simpleDetection(start, end, text[start:end], tokenstore.EntityPasswordHash)
		d.need = &need{kind: needUser, names: []string{strings.ToLower(m[1])}}
		out = append(out, d)
	}
}

// --- the name of an email address on its own --------------------------------

// sampleNames are names that stand for one in documentation.
var sampleNames = map[string]bool{"foo.bar": true, "john.doe": true, "jane.doe": true, "first.last": true, "firstname.lastname": true, "your.name": true, "user.name": true, "some.one": true, "my.name": true}

// mailNames finds what may be the name of an email address: two or three
// parts of letters with dots between them, as "jane.roe" in
// "/home/jane.roe/". Code is written the same way ("value.name"), so each
// match needs the address to be known.
func mailNames(text string) (out []Detection) {
	for from := 0; ; {
		i := strings.IndexByte(text[from:], '.')
		if i < 0 {
			return out
		}
		dot := from + i
		start, end := dot, dot
		for start > 0 && dot-start <= 64 && isASCIILetter(text[start-1]) {
			start--
		}
		dots, last := 0, dot
		for end < len(text) && end-dot <= 64 && (isASCIILetter(text[end]) || text[end] == '.') {
			if text[end] == '.' {
				dots, last = dots+1, end
			}
			end++
		}
		if start == dot { // ".jane.roe": the name starts behind it
			from = dot + 1
			continue
		}
		from = max(end, dot+1)
		if last == end-1 { // the end of a sentence
			end, dots = last, dots-1
		}
		if dots < 1 || dots > 2 || !standsAsName(text, start, end) {
			continue
		}
		written := text[start:end]
		name := strings.ToLower(written)
		if sampleNames[name] || !isPersonsName(name) {
			continue
		}
		d := simpleDetection(start, end, written, tokenstore.EntityEmailLocal)
		d.need = needMailOf(text, end, name)
		d.need.host, d.need.hostAt = hostAround(text, start, end)
		out = append(out, d)
	}
}

// hostAround returns the dotted name text[start:end] is a part of if a dot next
// to it is written another way, "jane.roe[.]acmebank[.]com", with plain dots,
// and where in it that part starts. It may be a path as well: "jane.roe\.ssh".
func hostAround(text string, start, end int) (host string, at int) {
	if !dotFormBeforeRe.MatchString(text[max(0, start-8):start]) && !dotFormAfterRe.MatchString(text[end:]) {
		return "", 0
	}
	from := max(0, start-256)
	window := text[from:min(len(text), end+256)]
	for _, m := range dotFormRuns(window) {
		if m[0] <= start-from && end-from <= m[1] {
			host, _ = splitDots(window[m[0]:m[1]])
			before, _ := splitDots(window[m[0] : start-from])
			return host, len(before)
		}
	}
	return "", 0
}

// isInHiddenHost reports whether a domain is found in host that covers
// host[start:end], so that the pass for such hosts will replace it.
func (e *Engine) isInHiddenHost(host string, start, end int) bool {
	dets, err := e.allDetections(host)
	if err != nil {
		return false
	}
	dets, _ = e.settle(e.filterAlreadyTokenized(dets, host), nil)
	return slices.ContainsFunc(resolveOverlaps(dets), func(d Detection) bool {
		return d.Lookups[0].Type == tokenstore.EntityDomain && d.Start < end && start < d.End
	})
}

// needMailOf is the need of name, which ends at end.
func needMailOf(text string, end int, name string) *need {
	return &need{kind: needMail, names: []string{name}, address: mailHostStartRe.MatchString(text[end:min(len(text), end+16)])}
}

// standsAsName reports whether text[start:end] is no part of a longer name,
// and not called or set.
func standsAsName(text string, start, end int) bool {
	dotFile := start > 1 && text[start-1] == '.' && (text[start-2] == '\\' || text[start-2] == '/') // "/home/.jane.roe"
	if start > 0 && !dotFile && (isAlnumByte(text[start-1]) || strings.IndexByte("._-$~", text[start-1]) >= 0) {
		return false
	}
	if end == len(text) {
		return true
	}
	if isAlnumByte(text[end]) || strings.IndexByte("_-", text[end]) >= 0 {
		return false
	}
	if text[end] == '.' && end+1 < len(text) && (isAlnumByte(text[end+1]) || text[end+1] == '.') {
		return false
	}
	rest := strings.TrimLeft(text[end:min(len(text), end+8)], " \t")
	return rest == "" || rest[0] != '(' && rest[0] != '='
}

var (
	dotFormBeforeRe = regexp.MustCompile(dotForms + `$`)
	dotFormAfterRe  = regexp.MustCompile(`^(?:\\{1,2}\.|` + encodedDot + `|\[\.\]|\[dot\])[A-Za-z0-9]`)
)

// mailHostStartRe is the "@" of an address behind its name, also of one whose
// host has no ending: "jane.roe@widgetcorp".
var mailHostStartRe = regexp.MustCompile(mailRestRe.String() + `[A-Za-z0-9\[]`)

// isPersonsName reports whether the parts of name have two letters or more,
// and are not all everyday words.
func isPersonsName(name string) bool {
	switch name[strings.LastIndexByte(name, '.'):] {
	case ".com", ".net", ".org":
		return false
	}
	rare := false
	for part := range strings.SplitSeq(name, ".") {
		if len(part) < 2 {
			return false
		}
		rare = rare || !commonWords()[part] || personNames[part] && !everydayNames[part]
	}
	return rare
}

// --- the client's name at a provider ---------------------------------------

// tenantHosts are providers that give each customer a name of its own in
// front of theirs, but for those in tenantSubdomainSaaSSuffixes: there the
// name is replaced always.
var tenantHosts = func() map[string]bool {
	m := map[string]bool{}
	for _, h := range strings.Fields(`sharepoint.com onmicrosoft.com slack.com salesforce.com force.com salesforce-sites.com site.com servicenow.com workday.com myworkday.com
		myworkdayjobs.com successfactors.com sapsf.com ariba.com oraclecloud.com netsuite.com zoom.us webex.com ringcentral.com gotomeeting.com box.com egnyte.com sharefile.com dropbox.com
		docusign.net bamboohr.com greenhouse.io lever.co workable.com recruitee.com personio.com personio.de hibob.com namely.com rippling.com breezy.hr smartrecruiters.com icims.com taleo.net
		freshworks.com hubspot.com hubspotpagebuilder.com intercom.io helpscoutdocs.com happyfox.com statuspage.io pagerduty.com opsgenie.com splunkcloud.com sumologic.com datadoghq.com
		duosecurity.com oktapreview.com okta-emea.com okta-gov.com pingone.com pingidentity.com jumpcloud.com cyberark.cloud secretservercloud.com beyondtrustcloud.com lastpass.com
		monday.com clickup.com airtable.com notion.site basecamphq.com teamwork.com wrike.com aha.io productboard.com jira.com visualstudio.com jfrog.io myjetbrains.com
		tableau.com snowflakecomputing.com looker.com cloud.databricks.com azuredatabricks.net domo.com qualtrics.com surveymonkey.com typeform.com
		myshopify.com bigcartel.com squarespace.com wordpress.com wixsite.com webflow.io instructure.com blackboard.com moodlecloud.com zohocorp.com zoho.com odoo.com
		crm.dynamics.com dynamics.com powerappsportals.com b2clogin.com ciamlogin.com mimecast.com proofpoint.com barracudanetworks.com zscaler.net zscalertwo.net zscloud.net`) {
		m[h] = true
	}
	return m
}()

// isAllowedTenant reports whether the allow list has the client's name, or a
// domain it belongs to.
func (e *Engine) isAllowedTenant(name string) bool {
	set := e.allowPatterns.Load()
	return set.names[name] || set.matches(name, tokenstore.EntityTenant) ||
		slices.ContainsFunc(e.store.DomainsNamed(name), func(real string) bool { return set.matches(real, tokenstore.EntityDomain) })
}

// withTenant adds to a domain or email match the names in its subdomain that
// may be the client's.
func withTenant(d Detection, parts domainParts) Detection {
	if parts.subdomainPrefix == "" || !tenantHosts[strings.ToLower(parts.registrable)] {
		return d
	}
	var names []string
	for _, label := range strings.Split(strings.ToLower(strings.TrimSuffix(parts.subdomainPrefix, ".")), ".") {
		names = append(names, label)
		if strings.Contains(label, "-") {
			names = append(names, strings.Split(label, "-")...)
		}
	}
	var may []string
	for _, name := range names {
		if isRareName(name) && !techWords[name] {
			may = append(may, name)
		}
	}
	if len(may) > 0 {
		d.need = &need{kind: needDomain, names: may, orElse: true}
	}
	return d
}

const tenantLabel = "tenant"

// withTenantHidden returns d with name replaced in its subdomain.
func (d Detection) withTenantHidden(name string) Detection {
	n, format := len(d.Lookups), d.Format
	d.Lookups = append(d.Lookups[:n:n], lookup{Real: name, Type: tokenstore.EntityTenant, label: tenantLabel})
	d.Format = func(tokens []string) string {
		out := format(tokens[:n])
		for from := strings.LastIndexByte(out, '@') + 1; ; {
			i := strings.Index(out[from:], name)
			if i < 0 {
				return out
			}
			start, end := from+i, from+i+len(name)
			if (start == 0 || strings.IndexByte("@.-", out[start-1]) >= 0) && end < len(out) && strings.IndexByte(".-", out[end]) >= 0 {
				return out[:start] + tokens[n] + out[end:]
			}
			from = end
		}
	}
	return d
}
