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

// maxAts is how many "@" are tried as the one before the host.
const maxAts = 20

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
		if l, ok := parseLinkLogin(text, next, kindOfLink(text, at)); ok {
			out = append(out, l)
			next = max(next, l.host[1])
		}
	}
}

// linkKind is what a scheme says about the text behind it.
type linkKind int

const (
	otherLink linkKind = iota
	webLink            // a port and a path with an "@" are common
	dataLink           // a database, queue, directory or file server: "x:y@" is a login
)

// kindOfLink returns the kind of the link whose "://" is at i.
func kindOfLink(text string, i int) linkKind {
	start := i
	for start > 0 && i-start < 20 && (isAlnumByte(text[start-1]) || text[start-1] == '+') {
		start--
	}
	for start < i && !isASCIILetter(text[start]) {
		start++ // a scheme starts with a letter: "+mysql://" is a line of a diff
	}
	scheme, _, _ := strings.Cut(strings.ToLower(text[start:i]), "+")
	switch scheme {
	case "http", "https":
		return webLink
	case "mongodb", "postgres", "postgresql", "mysql", "mariadb", "redis", "rediss", "amqp", "amqps", "ldap", "ldaps", "ftp", "ftps", "sqlserver", "mssql":
		return dataLink
	}
	return otherLink
}

// portNumbers are the usual ports of a dataLink.
var portNumbers = wordSet(`21 389 636 990 1433 3268 3269 3306 3307 5432 5433 5671 5672 6379 6380 6432 26379 27017 27018 27019`)

// webPorts are the usual ones of web servers.
var webPorts = wordSet(`80 81 443 591 3000 3001 3002 3003 3030 4000 4200 4443 5000 5001 5173 5601 6443 7000 7001 7080 7443 8000 8001 8008 8010 8080 8081 8082 8083 8086 8088 8090 8123 8161 8181 8200 8443 8500 8834 8888 9000 9001 9080 9090 9200 9443 9999 10000 10443 15672`)

// isPort reports whether digits, behind user and with rest behind them, are
// the port of a host and not the start of a password.
func isPort(kind linkKind, user, digits, rest string) bool {
	if rest == "" || strings.IndexByte("/?#,;)]}\\", rest[0]) < 0 {
		return rest == ""
	}
	if kind == otherLink || digits == "" || user == "" && kind == webLink || variableRe.MatchString(user) || isHostName(user) {
		return digits != "" || kind == otherLink
	}
	path, _, _ := strings.Cut(rest[1:], "@")
	switch rest[0] {
	case '/', '?', '\\':
		if kind == webLink && rest[0] == '/' && path != "" && !webPorts[digits] && !strings.ContainsAny(path, "/?=") {
			// "https://bob:2024/Winter@portal.acmebank.com"
			host := rest[1+len(path):]
			if end := linkHostEnd(host, 1); end > 0 && strings.Contains(host[:end], ".") {
				return false
			}
		}
		return kind == webLink || portNumbers[digits] || strings.Contains(path, "=")
	case '#':
		return strings.HasPrefix(path, "/")
	case ',':
		return moreHostsRe.MatchString(path)
	}
	return path == "" // "(http://web:80)@x"
}

// moreHostsRe is another host of the list a cluster's link has.
var moreHostsRe = regexp.MustCompile(`^[\w.-]+:\d+(?:[,/?]|$)`)

// isHostName reports whether what stands before a ":" is a host rather than
// a user name: "github.com", not "john.smith".
func isHostName(s string) bool {
	if s == "localhost" || isDottedQuad(s) {
		return true
	}
	if !strings.Contains(s, ".") || strings.ContainsAny(s, "@%") {
		return false
	}
	_, _, ok := domainReplacement(strings.ToLower(s))
	return ok || isBuiltinHost(s)
}

// templateHostRe is a host that is filled in later.
var templateHostRe = regexp.MustCompile(`^(?:[$#]?\{|\$\(|\$[A-Za-z_]|<|%s|%\(|%[A-Z_]+%|\*\*)`)

// looseLogin finds the password in front of a host that linkHostEnd does
// not take: a variable, or something malformed. It returns the place of
// the "@", or -1.
func looseLogin(kind linkKind, run string, colon int) int {
	if kind == otherLink {
		return -1
	}
	user := run[:colon]
	if isHostName(user) || kind == webLink && strings.HasPrefix(user, "git@") {
		return -1
	}
	before, _, slash := strings.Cut(run[colon+1:], "/")
	port := slash && variableRe.MatchString(before)
	first, tries := -1, 0
	for i := colon + 1; i+1 < len(run) && tries < maxAts; i++ {
		if run[i] != '@' {
			continue
		}
		if tries++; port && i > colon+1+len(before) {
			return -1 // "http://app:$PORT/@x"
		}
		if templateHostRe.MatchString(run[i+1:]) {
			return i // an "@" before it is the password's own
		}
		if first < 0 && isAlnumStart(run[i+1:]) {
			first = i
		}
	}
	return first
}

// looseHostEnd returns where the name that starts at i ends, in a host that
// is followed by something odd: "db01:5432:foo".
func looseHostEnd(run string, i int) int {
	end := i
	for end < len(run) && (isAlnumByte(run[end]) || strings.IndexByte(".-_", run[end]) >= 0) {
		end++
	}
	return end
}

func parseLinkLogin(text string, start int, kind linkKind) (l linkLogin, ok bool) {
	end := start
	for end < len(text) && end-start < maxLinkLogin && strings.IndexByte(" \t\r\n\"'", text[end]) < 0 {
		if text[end] == ':' && strings.HasPrefix(text[end:], "://") {
			break // the next link
		}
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
	// "jane@acmebank.com:2024#x@db01" is a login with an email address.
	isPassword := func() bool {
		digits := run[colon+1 : digitsAfter(run, colon+1)]
		return kind == dataLink && digits != "" && !isPort(kind, run[:colon], digits, run[colon+1+len(digits):]) && strings.Contains(run[colon:], "@")
	}
	if colon < 0 || at < colon && linkHostEnd(run, at+1) >= 0 && !isPassword() {
		// No password: "https://git@github.com/x.git".
		if e := linkHostEnd(run, at+1); at > 0 && e > 0 {
			return linkLogin{user: [2]int{start, start + at}, host: [2]int{start + at + 1, start + e}}, true
		}
		return l, false
	}
	user := run[:colon]
	if digits := run[colon+1 : digitsAfter(run, colon+1)]; digits != "" && isPort(kind, user, digits, run[colon+1+len(digits):]) {
		return l, false
	}
	best, tries := -1, 0
	for i := colon + 1; i < len(run) && tries < maxAts; i++ {
		if run[i] != '@' {
			continue
		}
		tries++
		e := linkHostEnd(run, i+1)
		if e < 0 {
			continue // an "@" of the password's own
		}
		pass, host := run[colon+1:i], run[i+1:e]
		dotted := strings.Contains(host, ".") || host[0] == '['
		if strings.Contains(pass, "://") || strings.Contains(pass, "/") && (isPathOwner(kind, user) ||
			kind != dataLink && !dotted && strings.HasSuffix(pass, "/") || variableRe.MatchString(pass[:strings.IndexByte(pass, '/')])) {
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
	if best >= 0 && kind != otherLink {
		// "p@ss7Word@${DB_HOST}": "ss7Word" is not the host.
		if i := looseLogin(kind, run, colon); i > best && templateHostRe.MatchString(run[i+1:]) && !strings.ContainsAny(run[best+1:i], "/?#") {
			best = -1
		}
	}
	if best < 0 {
		if best = looseLogin(kind, run, colon); best < 0 {
			return l, false
		}
		at := start + best
		return linkLogin{user: [2]int{start, start + colon}, pass: [2]int{start + colon + 1, at}, host: [2]int{at + 1, start + looseHostEnd(run, best+1)}}, true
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

// isPathOwner reports whether a "/" behind user and ":" rather belongs to a
// path: "git@github.com:org/repo@main".
func isPathOwner(kind linkKind, user string) bool {
	switch kind {
	case dataLink:
		return false
	case webLink:
		return isHostName(user) || strings.HasPrefix(user, "git@")
	}
	return strings.ContainsAny(user, "@.") || user == "localhost"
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
		switch {
		case host == "":
		case isBareHost(host):
			out = append(out, simpleDetection(l.host[0], l.host[1], host, tokenstore.EntityCustomBlock))
		default:
			// Behind a login "acmebank.in" is a host, and no file name.
			lower := strings.ToLower(host)
			if repl, parts, ok := domainReplacement(lower); ok && filenameCollisionTLDs[parts.suffix] && !isOwnDomainToken(lower) && !isReservedDomain(lower) && lower == host {
				out = append(out, Detection{
					Start: l.host[0], End: l.host[1],
					Lookups: []lookup{{Real: repl.registrable, Type: tokenstore.EntityDomain}},
					Format:  func(tokens []string) string { return repl.format(tokens[0]) },
				})
			}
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
