package redact

import (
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
)

// need is the name a match needs. A match that stays without it as well has
// orElse set.
type need struct {
	kind   needKind
	names  []string // in small letters; the first that is known counts
	orElse bool
}

// needKey starts a kept value that is a kind and a name.
const needKey = "\x01"

// owners holds the values of one text by the names they give.
type owners map[string]string

func (o owners) add(real string, typ tokenstore.EntityType) {
	if typ == tokenstore.EntityDomain {
		name, _, _ := strings.Cut(real, ".")
		o.put(needDomain, name, real)
	}
}

func (o owners) put(kind needKind, name, real string) {
	if key := string(kind) + name; o[key] == "" {
		o[key] = real
	}
}

// ownerOf returns the known value name belongs to.
func (e *Engine) ownerOf(kind needKind, name string, inText owners) (string, bool) {
	var stored []string
	if kind == needDomain {
		stored = e.store.DomainsNamed(name)
	}
	allowed := e.allowPatterns.Load()
	for _, real := range stored {
		if !allowed.matches(real, tokenstore.EntityDomain) {
			return real, true
		}
	}
	real, ok := inText[string(kind)+name]
	return real, ok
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
		if strings.Contains(real, ".") && !strings.Contains(real, "@") {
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
	return d.withTenantHidden(name)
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
		if len(name) >= 4 && !commonWords()[name] && !techWords[name] {
			may = append(may, name)
		}
	}
	if len(may) > 0 {
		d.need = &need{kind: needDomain, names: may, orElse: true}
	}
	return d
}

// withTenantHidden returns d with name replaced in its subdomain.
func (d Detection) withTenantHidden(name string) Detection {
	n, format := len(d.Lookups), d.Format
	d.Lookups = append(d.Lookups[:n:n], lookup{Real: name, Type: tokenstore.EntityCustomBlock})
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
