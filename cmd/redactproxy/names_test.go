package main

import (
	"bufio"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

func TestOfferNameForms(t *testing.T) {
	name := func(v string) rules.Entry { return rules.Entry{Value: v} }
	dom := func(v string) rules.Entry { return rules.Entry{Value: v, IsDomain: true} }
	for label, c := range map[string]struct {
		typed, existing []rules.Entry
		answers, want   string
	}{
		"domain, yes":          {[]rules.Entry{dom("acmecorp.com")}, nil, "y\n", "acmecorp"},
		"domain, default":      {[]rules.Entry{dom("acmecorp.co.uk")}, nil, "\n", "acmecorp"},
		"domain, no":           {[]rules.Entry{dom("acmecorp.com")}, nil, "n\n", ""},
		"subdomain":            {[]rules.Entry{dom("www.acmecorp.com")}, nil, "\n", "acmecorp"},
		"internal":             {[]rules.Entry{dom("corp.zorblax.lan")}, nil, "\n", "zorblax"},
		"common, default":      {[]rules.Entry{dom("target.com")}, nil, "\n", ""},
		"common, yes":          {[]rules.Entry{dom("target.com")}, nil, "y\n", "target"},
		"short, default":       {[]rules.Entry{dom("acme.com")}, nil, "\n", ""},
		"too short to ask":     {[]rules.Entry{dom("ab.com")}, nil, "y\n", ""},
		"two words":            {[]rules.Entry{name("Acme Corp")}, nil, "\n", "AcmeCorp"},
		"three words":          {[]rules.Entry{name("Acme Bank  Ltd")}, nil, "\n", "AcmeBankLtd"},
		"joined common":        {[]rules.Entry{name("Data Base")}, nil, "\n", ""},
		"one word":             {[]rules.Entry{name("Zorblax")}, nil, "y\n", ""},
		"end of input":         {[]rules.Entry{dom("acmecorp.com")}, nil, "", "acmecorp"},
		"typed as a name":      {[]rules.Entry{name("AcmeCorp"), dom("acmecorp.com")}, nil, "y\n", ""},
		"covered by a part":    {[]rules.Entry{name("acme"), dom("acmecorp.com")}, nil, "y\n", ""},
		"already in the list":  {[]rules.Entry{dom("acmecorp.com")}, []rules.Entry{name("AcmeCorp")}, "y\n", ""},
		"asked once":           {[]rules.Entry{dom("acmecorp.com"), dom("acmecorp.in"), name("Acme Corp")}, nil, "y\ny\ny\n", "acmecorp"},
		"declined, asked once": {[]rules.Entry{dom("acmecorp.com"), dom("acmecorp.in")}, nil, "n\ny\n", ""},
		"not a domain":         {[]rules.Entry{dom("https://x y")}, nil, "y\n", ""},
	} {
		got := offerNameForms(bufio.NewReader(strings.NewReader(c.answers)), c.typed, c.existing, "wizard")
		var values []string
		for _, e := range got {
			if e.IsDomain || e.Regex || !strings.Contains(e.Note, "form of") && !strings.Contains(e.Note, "name in") {
				t.Errorf("%s: odd entry %+v", label, e)
			}
			values = append(values, e.Value)
		}
		if s := strings.Join(values, ","); s != c.want {
			t.Errorf("%s: added %q, want %q", label, s, c.want)
		}
	}
}
