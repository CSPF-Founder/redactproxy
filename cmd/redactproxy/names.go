package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

// A client's name is easy to give in one form and miss in another. A
// domain entry for acmecorp.com says nothing about "acmecorp" in
// acmecorp.sharepoint.com, a bucket, a login or a path; an entry for
// "Acme Corp" does not match "AcmeCorp", since a block entry's space needs
// something there (see blockWordSeparator in rules). The wizard asks about
// those forms and `rules block` mentions them; neither adds one by itself,
// because a block entry matches inside longer words too, and the short
// form of a name can be an everyday word.

// nameForm is another form of a block entry worth blocking.
type nameForm struct {
	value string
	note  string
	// common marks a form likely to hide ordinary text as well.
	common bool
}

// otherNameForm returns the form of e the user should be asked about: the
// name in a domain, or a multi-word name written as one word.
func otherNameForm(e rules.Entry) (nameForm, bool) {
	value := strings.TrimSpace(e.Value)
	if e.Regex || value == "" {
		return nameForm{}, false
	}
	if e.IsDomain {
		domain, _, ok := redact.DomainRegistrablePart(value)
		if !ok {
			if !redact.LooksLikeHostname(value) {
				return nameForm{}, false
			}
			// An internal name: the label before the last is the
			// organization's in "corp.acme.local".
			labels := strings.Split(strings.ToLower(value), ".")
			domain = strings.Join(labels[max(0, len(labels)-2):], ".")
		}
		name, _, _ := strings.Cut(domain, ".")
		if len(name) < 3 {
			return nameForm{}, false
		}
		return nameForm{name, "name in " + value, len(name) < 5 || everydayWords[name]}, true
	}
	words := strings.Fields(value)
	if len(words) < 2 {
		return nameForm{}, false
	}
	joined := strings.Join(words, "")
	return nameForm{joined, "joined form of " + value, len(joined) < 6 || everydayWords[strings.ToLower(joined)]}, true
}

// coveredByLiteral reports whether a block entry already matches value: a
// literal one matches as a substring, whatever the case.
func coveredByLiteral(value string, entries ...[]rules.Entry) bool {
	low := strings.ToLower(value)
	for _, list := range entries {
		for _, e := range list {
			v := strings.ToLower(strings.TrimSpace(e.Value))
			if !e.Regex && !e.IsDomain && v != "" && strings.Contains(low, v) {
				return true
			}
		}
	}
	return false
}

// offerNameForms asks about the other form of each entry typed in this run
// of the wizard and returns the ones accepted. existing is the
// engagement's block list.
func offerNameForms(r *bufio.Reader, typed, existing []rules.Entry, note string) []rules.Entry {
	var out []rules.Entry
	asked := map[string]bool{}
	for _, e := range typed {
		f, ok := otherNameForm(e)
		if !ok || asked[strings.ToLower(f.value)] || coveredByLiteral(f.value, typed, existing, out) {
			continue
		}
		if len(asked) == 0 {
			fmt.Println("Other forms of these names. An entry also matches inside longer words.")
		}
		asked[strings.ToLower(f.value)] = true
		q := fmt.Sprintf("Also hide %q wherever it appears?", f.value)
		if f.common {
			q = fmt.Sprintf("Also hide %q wherever it appears? It may match ordinary text too", f.value)
		}
		if promptYesNo(r, q, !f.common) {
			out = append(out, rules.Entry{Value: f.value, Note: note + ", " + f.note, Label: e.Label})
		}
	}
	if len(asked) > 0 {
		fmt.Println()
	}
	return out
}

// printNameFormHint tells a `rules block` user about the other form.
func printNameFormHint(out io.Writer, e rules.Entry, block []rules.Entry) {
	f, ok := otherNameForm(e)
	if !ok || coveredByLiteral(f.value, block) {
		return
	}
	label := ""
	if e.Label != "" {
		label = "--label " + e.Label + " "
	}
	sayf(out, "note: this does not match %q on its own. To hide that as well: redactproxy rules block %s%q\n", f.value, label, f.value)
}

// everydayWords are words that are company names or the joined form of one
// and also turn up in ordinary text and code, so the default answer for
// them is no.
var everydayWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
		access account active agent alert allow alpha amount apple apply asset atlas audit
		backup balance bank base basic beacon block board bridge bright broker browser buffer build business
		cache canvas capital card carpet case center central chain change channel chase check circle citizen
		class clear client cloud cluster code command common company compass complete connect console contact
		content control core credit cross current custom customer
		data database default delta demo design desktop detail device digital direct discover display document
		domain drive dynamic echo edge editor element email energy engine enterprise entry error event exchange
		express extra feature federal field figure file filter final finance first fixed flash focus folder format
		forward frame front future gateway general global google grade graph green group guard handle health
		home host icon image impact index infinity input inside insight instance intel internal internet item
		kernel label ledger level library light limit line link list live local logic login machine magic mail
		manage manager market master match media medium member memory merge message meta method metro micro mobile
		model modern module monitor motion native network node normal notify number object office online open
		option oracle orange order origin output package page panel parent park partner password path pattern
		payment people phase phone pilot pixel place plain planet platform player point policy port portal
		position power premier press prime print private process product profile progress project proxy public
		pulse query quick radar range rapid ready record region register release remote render report request
		reset resource response result review right root router safe sample scale scan schedule school scope
		score screen script search second secure security select sense server service session shell shield signal
		simple single site smart social solid solution source space spark speed square stable stack staff stage
		standard start state static status storage store stream street string studio style summit super supply
		support switch system table target team template terminal test text theme thread time title token tool
		total touch tower track trade traffic transfer transport travel trigger trust union unique unit united
		universal update upgrade user value vault vector version video view virtual visa vision visual watch wave
		window wire wireless word work worker world zone`) {
		m[w] = true
	}
	return m
}()
