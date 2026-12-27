package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// This file finds passwords that carry no "password" label but stand
// where a known tool or file format puts one. Each rule is tied to that
// tool's name or fixed marker: a password has no shape of its own, so the
// position is the only signal.

// unlabelledPasswords are the rules passwordDetector runs after its own.
// Each returns the [start, end) spans of the passwords in text.
var unlabelledPasswords = []func(text string) [][2]int{
	loginLinePasswords,
	toolFlagPasswords,
	impacketTargetPasswords,
	sshpassPasswords,
	elementPasswords,
	attributePasswords,
	formPasswords,
	loginAtHostPasswords,
	prosePasswords,
	loginLineEndPasswords,
	crackedPasswords,
	impacketQuotedPasswords,
	ldapToolPasswords,
	passwordOptions,
	kerbrutePasswords,
}

// isLiteralPassword reports whether val, found by position, is a password
// and not a stand-in for one. Unlike passwordValueSpan it accepts plain
// letters: "-p Winter" on a command line is a value, never a variable.
func isLiteralPassword(val string) bool {
	n := utf8.RuneCountInString(val)
	if n < 4 || n > 200 || strings.HasPrefix(val, tokenstore.TokenPasswordPrefix) ||
		strings.HasPrefix(val, tokenstore.TokenPasswordHashPrefix) {
		return false
	}
	switch strings.ToLower(val) {
	case "pass", "test", "password1", "yourpassword", "your_password":
		return false
	}
	return !passwordNonValues[strings.ToLower(val)] && !isPasswordPlaceholder(val) &&
		(val[0] != '{' || val[len(val)-1] != '}') && !strings.HasPrefix(val, "#{")
}

// writtenEndRe is what may end an unquoted value in escaped text: a line
// break or tab written out (group 1), once or twice escaped, or a color
// code or quote.
var writtenEndRe = regexp.MustCompile(`(\\{1,4}(?:r\\{1,4}n|[nrt]))|\\{1,4}(?:["']|(?:u001[bB]|x1[bB]|033|e)\[)`)

// newKeyRe is the start of the next line of a config or log: "DB_HOST=",
// "- user:", "\"host\":".
var newKeyRe = regexp.MustCompile(`^[ \t]*(?:- )?["']?[A-Za-z_][\w.-]*["']?[ \t]*[:=]`)

// valueEnd returns where the unquoted secret text[start:end] ends in
// escaped text, where a line break is a "\n" and the closing quote a "\"
// and a quote. A backslash can be part of a password ("Win\ter2025!"), so
// an "\n", "\r" or "\t" only ends it before a new key, another escape or
// the end, or if what stands before it is a password by itself. What is
// stored must be the password alone, or it is not known when it comes up
// without its label.
func valueEnd(text string, start, end int) int {
	for from := start; from < end; {
		m := writtenEndRe.FindStringSubmatchIndex(text[from:end])
		if m == nil {
			break
		}
		at, next := from+m[0], from+m[1]
		if m[2] < 0 {
			end = at
			break
		}
		rest, before := text[next:min(len(text), next+80)], text[start:at]
		tab := text[next-1] == 't'
		ends := next >= end || rest[0] == '\\' || newKeyRe.MatchString(rest)
		if ends && (!tab || len(before) >= 4 && !passwordCodeIdentRe.MatchString(before)) || knownValueEligible(before) {
			end = at
			break
		}
		from = next
	}
	for end > start && text[end-1] == '\\' {
		end--
	}
	return end
}

// --- netexec login line ---

// loginLineRe is the result line of netexec and crackmapexec,
// "[+] ACME\alice:Summer2024! (Pwn3d!)", up to the password. "[-]" is a
// failed try, which often holds a password that works elsewhere.
var loginLineRe = regexp.MustCompile(`\[[+-]\][ \t]+[\w.-]{1,64}\\{1,4}[^\s:\\]{1,64}:([^\s\x1b]+)`)

// closingQuoteRe is the end of the JSON string the line stands in.
var closingQuoteRe = regexp.MustCompile(`"[,}\])]*$`)

var ntHashOnlyRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}$`)

func loginLinePasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "[+]") && !strings.Contains(text, "[-]") {
		return nil
	}
	for _, m := range loginLineRe.FindAllStringSubmatchIndex(text, -1) {
		end := valueEnd(text, m[2], m[3])
		if loc := closingQuoteRe.FindStringIndex(text[m[2]:end]); loc != nil {
			end = m[2] + loc[0]
		}
		if v := text[m[2]:end]; isLiteralPassword(v) && !ntHashOnlyRe.MatchString(v) { // hashDetector has the hashes
			out = append(out, [2]int{m[2], end})
		}
	}
	return out
}

// --- -p on a pentest tool ---

// toolFlagRe is the password flag of a tool whose -p can only be a
// password. The tool's name must stand on the same command line, since
// -p is a port to nmap and ssh.
var toolFlagRe = regexp.MustCompile(`\b(?:evil-winrm|netexec|nxc|crackmapexec|cme|smbmap|certipy(?:-ad)?|bloodhound-python|ldapdomaindump|hydra|medusa|bloodyAD)(?:\.py)?[ \t](?:[^\n|;&]|\\\r?\n){0,400}?[ \t](?:-p|--?password)(?:[ \t]+|=)`)

// wordListRe is a file of passwords given to -p.
var wordListRe = regexp.MustCompile(`(?i)\.(?:txt|lst|list|dic|dict)$`)

func toolFlagPasswords(text string) [][2]int {
	// Searching for the names first is far cheaper than the pattern.
	if !containsAny(text, "evil-winrm", "netexec", "nxc", "crackmapexec", "cme", "smbmap", "certipy", "bloodhound-python", "ldapdomaindump", "hydra", "medusa", "bloodyAD") {
		return nil
	}
	return shellPasswords(text, toolFlagRe)
}

func containsAny(text string, subs ...string) bool {
	for _, s := range subs {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// shellPasswords returns the shell word after each match of flag.
func shellPasswords(text string, flag *regexp.Regexp) (out [][2]int) {
	for _, m := range flag.FindAllStringIndex(text, -1) {
		start, end, quoted := shellWord(text, m[1])
		if v := text[start:end]; isLiteralPassword(v) && (quoted || !wordListRe.MatchString(v)) {
			out = append(out, [2]int{start, end})
		}
	}
	return out
}

// shellWord returns the argument that starts at pos, without its quotes.
// An unclosed quote gives an empty word.
func shellWord(text string, pos int) (start, end int, quoted bool) {
	if pos < len(text) && (text[pos] == '\'' || text[pos] == '"') {
		n := strings.IndexAny(text[pos+1:], text[pos:pos+1]+"\n")
		if n < 0 || text[pos+1+n] == '\n' {
			return pos, pos, true
		}
		return pos + 1, pos + 1 + n, true
	}
	n := strings.IndexAny(text[pos:], " \t\r\n'\"`;&|<>)")
	if n < 0 {
		n = len(text) - pos
	}
	return pos, valueEnd(text, pos, pos+n), false
}

// --- Impacket target ---

// impacketScripts are the Impacket scripts that take a target, in lower
// case. Packages install them as "impacket-secretsdump" too.
var impacketScripts = map[string]bool{
	"addcomputer": true, "atexec": true, "changepasswd": true, "dacledit": true, "dcomexec": true, "dpapi": true,
	"exchanger": true, "finddelegation": true, "get-gpppassword": true, "getadcomputers": true, "getadusers": true,
	"getlapspassword": true, "getnpusers": true, "getpac": true, "getst": true, "gettgt": true, "getuserspns": true,
	"lookupsid": true, "mssqlclient": true, "net": true, "netview": true, "owneredit": true, "psexec": true,
	"rbcd": true, "rdp_check": true, "reg": true, "rpcdump": true, "samedit": true, "samrdump": true,
	"secretsdump": true, "services": true, "smbclient": true, "smbexec": true, "smbpasswd": true, "tstool": true,
	"wmiexec": true, "wmipersist": true, "wmiquery": true,
}

// impacketArgs returns the [start, end) spans of the command lines after
// an Impacket script's name. A search by hand, since a pattern of all the
// names is slow on text full of other Python files.
func impacketArgs(text string) (out [][2]int) {
	isName := func(c byte) bool { return isAlnumByte(c) || c == '-' || c == '_' }
	add := func(start int) {
		if start >= len(text) || text[start] != ' ' && text[start] != '\t' {
			return
		}
		end := start
		for end < len(text) && end-start < 600 {
			c := text[end]
			if c == '\'' || c == '"' {
				// A ";" in quotes ends no command.
				if n := strings.IndexAny(text[end+1:min(len(text), start+600)], text[end:end+1]+"\n"); n >= 0 && text[end+1+n] == c {
					end += n + 2
					continue
				}
			}
			if c == '|' || c == ';' || c == '\n' && text[end-1] != '\\' && !strings.HasSuffix(text[:end], "\\\r") {
				break
			}
			end++
		}
		out = append(out, [2]int{start, end})
	}
	for pos := 0; ; {
		i := strings.Index(text[pos:], ".py")
		if i < 0 {
			break
		}
		dot := pos + i
		start := dot
		for start > 0 && isName(text[start-1]) {
			start--
		}
		pos = dot + 3
		if impacketScripts[strings.ToLower(text[start:dot])] {
			add(pos)
		}
	}
	const prefix = "impacket-" // also before ".py", so found first in "impacket-psexec.py"
	for pos := 0; ; {
		i := strings.Index(text[pos:], prefix)
		if i < 0 {
			break
		}
		pos += i + len(prefix)
		end := pos
		for end < len(text) && isName(text[end]) {
			end++
		}
		if impacketScripts[strings.ToLower(text[pos:end])] {
			add(end)
		}
		pos = end
	}
	// Each span holds the whole rest of its command line, so another
	// script named inside one ("psexec.py ... && wmiexec.py ...") is
	// covered already.
	slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
	kept := out[:0]
	for _, s := range out {
		if len(kept) > 0 && s[0] < kept[len(kept)-1][1] {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

// impacketTargetRe is the target, "[[domain/]user:password@]host", up to
// the password.
var impacketTargetRe = regexp.MustCompile(`(?:^|[\s'"])([^\s/@:'"]*/)?[^\s/@:'"-][^\s/@:'"]*:`)

// noHostScripts are the Impacket scripts that take "domain/user:password"
// and no host behind it.
var noHostScripts = []string{"getuserspns", "getnpusers", "getadusers", "getadcomputers", "gettgt", "getst", "finddelegation", "addcomputer", "rbcd", "dacledit", "owneredit"}

// takesNoHost reports whether the command before its arguments is one.
func takesNoHost(command string) bool {
	command = strings.TrimSuffix(strings.ToLower(command[max(0, len(command)-30):]), ".py")
	return slices.ContainsFunc(noHostScripts, func(name string) bool { return strings.HasSuffix(command, name) })
}

func impacketTargetPasswords(text string) (out [][2]int) {
	for _, c := range impacketArgs(text) {
		args := text[c[0]:c[1]]
		for _, m := range impacketTargetRe.FindAllStringSubmatchIndex(args, -1) {
			stop, quote := " \t\r\n'\"`", args[m[0]] == '\'' || args[m[0]] == '"'
			if quote {
				stop = args[m[0]:m[0]+1] + "\n"
			}
			val, rest := args[m[1]:], ""
			if n := strings.IndexAny(val, stop); n >= 0 {
				val, rest = val[:n], val[n+1:]
			}
			if !quote {
				val = val[:withoutBracket(val, 0, valueEnd(val, 0, len(val)))]
			}
			// The password may hold an "@" itself: the last one ends it,
			// which may stand after the quote ('user:pass'@host).
			at := strings.LastIndexByte(val, '@')
			if quote && strings.HasPrefix(rest, "@") {
				at = len(val)
			} else if m[2] >= 0 && takesNoHost(text[:c[0]]) {
				at = -1 // an "@" is the password's own
			}
			if at >= 0 {
				val = val[:at]
			}
			// Without "@host" (GetUserSPNs, getTGT) only domain/user:password
			// counts, and digits alone are an SPN's port.
			if at < 0 && (m[2] < 0 || strings.Trim(val, "0123456789") == "") {
				continue
			}
			if isLiteralPassword(val) && !strings.HasPrefix(val, "//") {
				out = append(out, [2]int{c[0] + m[1], c[0] + m[1] + len(val)})
			}
		}
	}
	return out
}

// impacketQuotedRe is a target with quotes around the password alone,
// "domain/user:'password'@host", up to the first of them. Group 1 is the
// domain, group 2 the quote, which a JSON string escapes.
var impacketQuotedRe = regexp.MustCompile(`(?:^|[\s'"])([^\s/@:'"\\]*/)?[^\s/@:'"\\-][^\s/@:'"\\]*(?:\\*['"])?:(\\*['"])`)

func impacketQuotedPasswords(text string) (out [][2]int) {
	for _, c := range impacketArgs(text) {
		for _, m := range impacketQuotedRe.FindAllStringSubmatchIndex(text[c[0]:c[1]], -1) {
			start, end, next, ok := quotedWord(text, c[0]+m[4])
			if !ok || !isOptionValue(text[start:end]) {
				continue
			}
			// "@host", or nothing more after a domain (GetUserSPNs, getTGT).
			if next < len(text) && text[next] == '@' || m[2] >= 0 && (next == len(text) || strings.IndexByte(" \t\r\n\\\"'`;|&)", text[next]) >= 0) {
				out = append(out, [2]int{start, end})
			}
		}
	}
	return out
}

// quotedWord returns what stands between the quotes that open at pos, and
// where the text goes on. A quote may be escaped, as in a JSON string; its
// other end then is too.
func quotedWord(text string, pos int) (start, end, next int, ok bool) {
	start = pos
	for start < len(text) && text[start] == '\\' {
		start++
	}
	if start == len(text) || text[start] != '\'' && text[start] != '"' {
		return 0, 0, 0, false
	}
	start++
	quote, line := text[pos:start], text[start:]
	if n := strings.IndexByte(line, '\n'); n >= 0 {
		line = line[:n]
	}
	n := strings.Index(line, quote)
	if n < 0 {
		return 0, 0, 0, false
	}
	return start, start + n, start + n + len(quote), true
}

// --- OpenLDAP's tools ---

var ldapToolRe = regexp.MustCompile(`\bldap(?:search|add|modify|modrdn|delete|compare|exop|whoami|passwd)[ \t]`)

// ldapToolPasswords finds the password after -w, and ldappasswd's new and
// old one after -s and -a.
func ldapToolPasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "ldap") {
		return nil
	}
	last := 0
	for _, m := range ldapToolRe.FindAllStringIndex(text, -1) {
		if m[0] < last {
			continue
		}
		flags := "w"
		if strings.HasPrefix(text[m[0]:], "ldappasswd") {
			flags = "wsa"
		}
		pos := m[1]
		for pos-m[1] < 2000 {
			start, end, next, ok := nextArgument(text, pos)
			if !ok {
				break
			}
			pos = next
			word := text[start:end]
			// "-w x", "-wx", and "-xw x" after options without a value.
			i := strings.IndexAny(word, flags)
			if len(word) < 2 || word[0] != '-' || i < 1 || strings.Trim(word[1:i], "xvnZLMcP") != "" {
				continue
			}
			from, to := start+i+1, end
			if from == to {
				if from, to, next, ok = nextArgument(text, pos); !ok {
					break
				}
				pos = next
			}
			if isOptionValue(text[from:to]) {
				out = append(out, [2]int{from, to})
			}
		}
		last = pos
	}
	return out
}

// --- kerbrute ---

var kerbruteRe = regexp.MustCompile(`\bkerbrute[\w.-]*[ \t]`)

// kerbruteValued are kerbrute's options that take a value.
var kerbruteValued = map[string]bool{"-d": true, "--domain": true, "--dc": true, "-o": true, "--output": true, "-t": true, "--threads": true, "--delay": true, "--hash-file": true}

// kerbrutePasswords finds the password of "kerbrute passwordspray", which is
// the word after the file of users.
func kerbrutePasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "passwordspray") {
		return nil
	}
	for _, m := range kerbruteRe.FindAllStringIndex(text, -1) {
		words := 0
		for pos := m[1]; pos-m[1] < 2000; {
			start, end, next, ok := nextArgument(text, pos)
			if !ok {
				break
			}
			pos = next
			word := text[start:end]
			if kerbruteValued[word] {
				if _, _, pos, ok = nextArgument(text, pos); !ok {
					break
				}
				continue
			}
			if strings.HasPrefix(word, "-") {
				continue
			}
			words++
			if words == 1 && word != "passwordspray" {
				break
			}
			if words == 3 {
				if isOptionValue(word) {
					out = append(out, [2]int{start, end})
				}
				break
			}
		}
	}
	return out
}

// nextArgument returns the next word of a command from pos on, without its
// quotes. ok is false at the end of the command.
func nextArgument(text string, pos int) (start, end, next int, ok bool) {
	for pos < len(text) {
		switch {
		case text[pos] == ' ' || text[pos] == '\t':
			pos++
			continue
		case strings.HasPrefix(text[pos:], "\\\n"):
			pos += 2
			continue
		case strings.HasPrefix(text[pos:], "\\\r\n"):
			pos += 3
			continue
		}
		break
	}
	if pos == len(text) || strings.IndexByte("\r\n;|&<>", text[pos]) >= 0 {
		return 0, 0, 0, false
	}
	if start, end, next, ok = quotedWord(text, pos); ok {
		return start, end, next, true
	}
	n := strings.IndexAny(text[pos:], " \t\r\n;|&<>\"'")
	if n < 0 {
		n = len(text) - pos
	}
	if n == 0 {
		return 0, 0, 0, false // a quote that closes the text around
	}
	return pos, withoutBracket(text, pos, valueEnd(text, pos, pos+n)), pos + n, true
}

// --- sshpass ---

// sshpassRe is sshpass up to its password, which may follow -p directly.
var sshpassRe = regexp.MustCompile(`\bsshpass[ \t]+(?:-v[ \t]+|-P[ \t]*\S+[ \t]+)*-p[ \t]*`)

func sshpassPasswords(text string) [][2]int {
	if !strings.Contains(text, "sshpass") {
		return nil
	}
	return shellPasswords(text, sshpassRe)
}

// --- XML element ---

// passwordElementRe is <password>...</password>, any element name ending
// in a password word, and unattend.xml's <Password><Value>...</Value>.
var passwordElementRe = regexp.MustCompile(`<(?:[\w-]+:)?[\w.-]*(?i:password|passwd|passphrase|pwd)(?:[ \t][^<>\n]{0,200})?>(?:\s*<(?i:value)>)?[ \t]*([^<>\n]{4,200})</`)

func elementPasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "</") {
		return nil
	}
	for _, m := range passwordElementRe.FindAllStringSubmatchIndex(text, -1) {
		val := strings.TrimRight(text[m[2]:m[3]], " \t\r")
		if isLiteralPassword(val) {
			out = append(out, [2]int{m[2], m[2] + len(val)})
		}
	}
	return out
}

// --- key="...Password" value="..." ---

// passwordAttributeRe is a setting whose name and value are attributes of
// one element, as in web.config's <add key="DbPassword" value="..."/> or
// a form's hidden field.
var passwordAttributeRe = regexp.MustCompile(`<[^<>]{0,200}?[\s](?:key|name|id)[ \t]*=[ \t]*["'][^"'<>\n]{0,80}?(?i:password|passwd|passphrase|pwd|secret)["']([^<>]{0,200}?)\s(?:value)[ \t]*=[ \t]*(?:"([^"\n]{4,200})"|'([^'\n]{4,200})')`)

// controlTypeRe is a form control whose value is a caption, not input.
var controlTypeRe = regexp.MustCompile(`(?i)\btype[ \t]*=[ \t]*["']?(?:submit|button|reset|checkbox|radio)\b`)

func attributePasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "value") {
		return nil
	}
	for _, m := range passwordAttributeRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[4], m[5]
		if start < 0 {
			start, end = m[6], m[7]
		}
		tag := text[m[0]:min(len(text), m[1]+400)] // the type may come after the value
		if n := strings.IndexByte(tag, '>'); n >= 0 {
			tag = tag[:n]
		}
		if isLiteralPassword(text[start:end]) && !controlTypeRe.MatchString(tag) {
			out = append(out, [2]int{start, end})
		}
	}
	return out
}

// --- user:password@host, user/password@host ---

// loginAtHostRe is a login in front of a host, on its own. Written like an
// email address, so the password has to look like one: capitals, small
// letters and digits.
var loginAtHostRe = regexp.MustCompile(`(?:^|[\s='"` + "`" + `(,;])([A-Za-z][\w.$-]{0,63})[:/]([^\s@'"` + "`" + `/:<>(){}\[\]|,;]{6,128})@`)

// rsyncHostRe is a host with an rsync module behind it: "host::data".
var rsyncHostRe = regexp.MustCompile(`^([A-Za-z0-9][\w.-]*)::\w`)

// addressLabels are the words before an email address and a ":".
var addressLabels = map[string]bool{
	"mailto": true, "mail": true, "email": true, "e-mail": true, "to": true, "from": true, "cc": true, "bcc": true, "reply-to": true,
	"smtp": true, "sip": true, "sips": true, "xmpp": true, "acct": true, "contact": true, "author": true, "owner": true, "sender": true,
	"recipient": true, "user": true, "username": true, "login": true, "account": true, "upn": true, "userprincipalname": true,
	"name": true, "id": true, "uid": true, "by": true, "npm": true,
}

func loginAtHostPasswords(text string) (out [][2]int) {
	if !strings.Contains(text, "@") {
		return nil
	}
	for _, m := range loginAtHostRe.FindAllStringSubmatchIndex(text, -1) {
		if addressLabels[strings.ToLower(text[m[2]:m[3]])] {
			continue
		}
		val := text[m[4]:m[5]]
		if !strings.ContainsFunc(val, unicode.IsLower) || !strings.ContainsFunc(val, unicode.IsUpper) || !strings.ContainsFunc(val, unicode.IsDigit) ||
			!isLiteralPassword(val) || strings.Contains(val, tokenstore.TokenEmailLocalPrefix) {
			continue
		}
		rest := text[m[1]:min(len(text), m[1]+300)]
		end := linkHostEnd(rest, 0)
		if h := rsyncHostRe.FindStringSubmatchIndex(rest); h != nil {
			end = h[3]
		}
		if end < 0 {
			continue
		}
		if host := strings.ToLower(rest[:end]); !isDottedQuad(host) {
			if _, _, ok := domainReplacement(host); !ok {
				continue // "uses: Azure/Login2x@v1", "registry/Tool2x@sha256"
			}
		}
		out = append(out, [2]int{m[4], m[5]})
	}
	return out
}
