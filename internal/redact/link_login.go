package redact

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// --- a login in a link: scheme://[user][:password]@host ------------------
//
// The scheme does not matter: a password can stand in a link to anything.
// Only the password is replaced, with the placeholder of a password, so it
// is the same one the password has next to a label or in a command. The
// host is left to the detectors for hosts and addresses; one they do not
// take, a bare machine name, is replaced here. The user name is left to
// the other detectors too (an email address, a block rule).
//
// Up to v1.0.0 the login and the host were replaced as one, for a list of
// schemes; see tokenstore.TokenConnStringMarker.

// maxLinkLogin is how far a login is read.
const maxLinkLogin = 2048

type linkLogin struct {
	user, pass, host [2]int // host without its port
}

// linkLogins returns the logins of the links in text.
func linkLogins(text string) (out []linkLogin) {
	for next := 0; ; {
		i := strings.Index(text[next:], "://")
		if i < 0 {
			return out
		}
		at := next + i
		next = at + 3
		// The scheme ends in a letter, a digit, or a sign in between
		// ("mysql+pymysql", "svn+ssh").
		if at == 0 || !isAlnumByte(text[at-1]) {
			continue
		}
		if l, ok := parseLinkLogin(text, next); ok {
			out = append(out, l)
			next = max(next, l.host[1])
		}
	}
}

func parseLinkLogin(text string, start int) (l linkLogin, ok bool) {
	end := start
	for end < len(text) && end-start < maxLinkLogin && strings.IndexByte(" \t\r\n\"'", text[end]) < 0 {
		end++
	}
	run := text[start:end]
	at := strings.IndexByte(run, '@')
	if at < 0 || run[0] == '[' {
		return l, false
	}
	colon := strings.IndexByte(run, ':')
	if slash := strings.IndexByte(run, '/'); slash >= 0 && (colon < 0 || slash < colon) {
		if slash < at {
			return l, false // the "@" is in the path
		}
		colon = -1
	}
	if colon < 0 || at < colon && linkHostEnd(run, at+1) >= 0 {
		// No password: "https://git@github.com/x.git".
		if e := linkHostEnd(run, at+1); at > 0 && e > 0 {
			return linkLogin{user: [2]int{start, start + at}, host: [2]int{start + at + 1, start + e}}, true
		}
		return l, false
	}
	user := run[:colon]
	if rest := strings.TrimLeft(run[colon+1:], "0123456789"); rest != run[colon+1:] && (rest == "" || strings.IndexByte("/?#,;)]}\\", rest[0]) >= 0) {
		return l, false // a port
	}
	best := -1
	for i := colon + 1; i < len(run); i++ {
		if run[i] != '@' {
			continue
		}
		e := linkHostEnd(run, i+1)
		if e < 0 {
			continue // an "@" of the password's own
		}
		pass, host := run[colon+1:i], run[i+1:e]
		dotted := strings.Contains(host, ".") || host[0] == '['
		if strings.Contains(pass, "://") || strings.Contains(pass, "/") && (strings.ContainsAny(user, "@.") || user == "localhost" ||
			!dotted && strings.HasSuffix(pass, "/") || variableRe.MatchString(pass[:strings.IndexByte(pass, '/')])) {
			break // "git@github.com:org/repo@main", "http://app:$PORT/@x"
		}
		best = i
		if dotted || strings.EqualFold(host, "localhost") {
			break
		}
		// "p@ss/w0rd@db01.acme.com" also has a bare host in it, "ss". The
		// real one follows, if nothing between them is a query's.
		next := strings.IndexByte(run[e:], '@')
		if next < 0 || strings.ContainsAny(run[e:e+next], "?&=#") {
			break
		}
	}
	if best < 0 {
		return l, false
	}
	e := linkHostEnd(run, best+1)
	l = linkLogin{
		user: [2]int{start, start + colon},
		pass: [2]int{start + colon + 1, start + best},
		host: [2]int{start + best + 1, start + e},
	}
	if cut := valueEnd(text, l.pass[0], l.pass[1]); cut < l.pass[1] {
		// A written line break: what follows it is another line.
		l.pass[1], l.host = cut, [2]int{cut, cut}
	}
	return l, true
}

// linkHostEnd returns where the host that starts at i ends, or -1 if there
// is none: a name or an address, then a port, the end or something else
// that cannot belong to a password that goes on.
func linkHostEnd(run string, i int) int {
	if i >= len(run) {
		return -1
	}
	end := i
	if run[i] == '[' {
		n := strings.IndexByte(run[i:], ']')
		if n < 0 {
			return -1
		}
		if addr, err := netip.ParseAddr(run[i+1 : i+n]); err != nil || !addr.Is6() {
			return -1
		}
		end = i + n + 1
	} else {
		for end < len(run) {
			r, size := utf8.DecodeRuneInString(run[end:])
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '-' && r != '_' {
				break
			}
			end += size
		}
		for end > i && run[end-1] == '.' {
			end--
		}
		host := run[i:end]
		if host == "" || !isAlnumStart(host) {
			return -1
		}
		last := host[strings.LastIndexByte(host, '.')+1:]
		if !strings.ContainsFunc(last, unicode.IsLetter) && !isDottedQuad(host) {
			return -1 // "18.2.0"
		}
		if n := len(host); n > 1 && (host[0] == 'v' || host[0] == 'V') && strings.Trim(host[1:], "0123456789.") == "" {
			return -1 // "v1.2"
		}
	}
	rest := run[end:]
	if strings.HasPrefix(rest, ":") {
		if port := strings.TrimLeft(rest[1:], "0123456789"); len(port) < len(rest)-1 {
			rest = port
		} else if len(rest) > 1 && strings.IndexByte("/$%{<", rest[1]) < 0 {
			return -1 // "sha256:0123..."
		}
	}
	if rest != "" && (strings.IndexByte("@:", rest[0]) >= 0 || isAlnumStart(rest)) {
		return -1
	}
	return end
}

func isAlnumStart(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// variableRe is a name that stands for a value: "${DB_PASS}", "{password}",
// "$PASS", "%s", "%(pw)s", "<password>", "***". A real password may start
// with "$" as well ("$ecret1").
var variableRe = regexp.MustCompile(`^(?:\$?\{+[^{}]*\}+|\$\([^()]*\)|\$[A-Z_][A-Z0-9_]*|\$[a-z_]+|%[a-z]|%[A-Z_]+%|%\([a-z_]+\)s|<[^<>]*>|\*+|\.\.\.)$`)

// isRandomName reports whether a user name is an access key: long, and
// letters and digits mixed as in no name.
func isRandomName(s string) bool {
	if len(s) < 20 {
		return false
	}
	digits, letters := 0, 0
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
		case isASCIILetter(c):
			letters++
		case c != '_' && c != '-':
			return false
		}
	}
	return digits >= 3 && letters >= 3
}

func linkLoginDetections(text string) (out []Detection) {
	secret := func(at [2]int) {
		d := simpleDetection(at[0], at[1], text[at[0]:at[1]], tokenstore.EntityPassword)
		d.exact = true // "S3cret@host.com" is no email address
		out = append(out, d)
	}
	for _, l := range linkLogins(text) {
		user, pass, host := text[l.user[0]:l.user[1]], text[l.pass[0]:l.pass[1]], text[l.host[0]:l.host[1]]
		if isRandomName(user) {
			secret(l.user)
		}
		if pass == "" || variableRe.MatchString(pass) || pass == "x-oauth-basic" ||
			strings.HasPrefix(pass, tokenstore.TokenPasswordPrefix) || strings.Contains(pass, tokenstore.TokenConnStringMarker) {
			continue
		}
		secret(l.pass)
		if host != "" && isBareHost(host) {
			out = append(out, simpleDetection(l.host[0], l.host[1], host, tokenstore.EntityCustomBlock))
		}
	}
	return out
}

// isBareHost reports whether host, of a link with a password in it, is a
// name no other detector takes for a host: one without a domain, or under
// one that is not public.
func isBareHost(host string) bool {
	lower := strings.ToLower(host)
	if host[0] == '[' || isDottedQuad(host) || isReservedDomain(lower) || strings.HasPrefix(lower, tokenstore.TokenCustomBlockPrefix) {
		return false
	}
	_, _, ok := domainReplacement(lower)
	return !ok && !isOwnDomainToken(lower)
}
