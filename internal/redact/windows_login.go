package redact

import (
	"regexp"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// --- Windows logins: ACMEBANK\jdoe -------------------------------------------
//
// A word, a backslash and a word is also a path, a registry key or an
// escape in code. So something has to show that it is a login: where it
// stands, or the first part in capitals. Both parts are replaced, each by a
// placeholder of its own, and searched for on their own from then on (see
// knownValues), unless they are everyday words.

const (
	winDomain = `([A-Za-z0-9][A-Za-z0-9.-]{1,63})`
	winSlash  = `(\\{1,4})`
	winUser   = `([A-Za-z0-9_][\w.$-]{1,63})`
)

var (
	// winLoginRes are logins shown by what is around them: the result line
	// of netexec, a password hash behind it, a command, whoami, and a label.
	winLoginRes = []struct {
		re    *regexp.Regexp
		proof loginProof
	}{
		{regexp.MustCompile(`\[[+*-]\][ \t]+` + winDomain + winSlash + winUser + `:`), byResult},
		{regexp.MustCompile(`(?:^|[^\w\\.-])` + winDomain + winSlash + winUser + `:(?:\d+:)?[0-9a-fA-F]{32}\b`), byCommand},
		{regexp.MustCompile(`(?i)(?:/user(?:name)?:|-credential[ \t]+|\brunas[ \t]+|-u(?:ser(?:name)?)?[ \t]+)["']?` + winDomain + winSlash + winUser), byCommand},
		{regexp.MustCompile(`(?i)\bwhoami(?:\.exe)?(?:[ \t][^\n]*)?\r?\n[ \t]*` + winDomain + winSlash + winUser), byCommand},
		{regexp.MustCompile(`(?i)\b(?:user(?:[ _-]?(?:name|id))?|account(?:[ _-]?name)?|login|logon|identity|samaccountname|run[ _-]?as(?:[ _-]?user)?|owner|principal|whoami)["']?[ \t]*(?:[:=]|\bis\b)[ \t]*["']?` + winDomain + winSlash + winUser), byLabel},
	}
	// netNTLMLoginRe is a captured response: user::DOMAIN:challenge:...
	netNTLMLoginRe = regexp.MustCompile(`(?m)(?:^|[\s"'])([\w.$-]{1,64})::([A-Za-z0-9][\w.-]{0,63}):[0-9a-fA-F]{16}:`)
	// capsLoginRe is a login by its form alone, in capitals and on its own.
	capsLoginRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(\[,;>|=])([A-Z][A-Z0-9-]{2,14})(\\{1,4})([A-Za-z][A-Za-z0-9._-]{1,19}\$?)`)
	// fqdnLoginRe is one with the domain's full name.
	fqdnLoginRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(\[,;:=])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(\\{1,2})([A-Za-z][A-Za-z0-9._-]{1,19}\$?)`)
)

// noWinDomain are first parts that are no domain: Windows' own, registry
// keys, those of examples, and the names of folders in capitals.
var noWinDomain = wordSet(`nt authority builtin workgroup apppool service iis hklm hkcu hkcr hku hkcc hkey software system sam security hardware
	system32 syswow64 windows winnt program programs programdata users temp tmp localhost local domain mydomain yourdomain domainname example contoso fabrikam
	src bin lib libs include inc obj debug release docs doc test tests build dist data config etc var root null machine computer computername
	hostname server and or error warning info todo note fixme line tcp udp ip http https ftp usb com lpt dos unc path file files dir folder`)

// commonAccounts are user names that are the same everywhere.
var commonAccounts = wordSet(`admin administrator administrators guest guests root backup test krbtgt system user users username everyone public default
	defaultaccount defaultuser0 wdagutilityaccount localservice networkservice service sa sysadmin domain password name me you none null anonymous nobody`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(s) {
		m[w] = true
	}
	return m
}

var (
	// fileEndRe is a name with the ending of a file. "john.smith" has none.
	fileEndRe = regexp.MustCompile(`(?i)\.(?:exe|dll|sys|com|scr|msi|cpl|ocx|drv|lnk|inf|cab|cat|pdb|lib|obj|so|bin|dat|bat|cmd|ps[12]|psm1|psd1|ps1xml|vb[aes]?|vbs|wsf|hta|js[xmp]?|jse|mjs|ts[xv]?|py[cwd]?|rb|pl|pm|go|rs|lua|sh|bash|[chors]|cc|cpp|cxx|hh|hpp|hxx|inl|rc|def|asm|idl|cs|cshtml|csproj|vb(?:proj|html)|vcxproj|props|targets|sln|resx?|resources|java|jar|class|war|kt|swift|php\d?|phtml|inc|aspx?|as[hcm]x|html?|s?css|less|json|xml|xsd|xslt?|ya?ml|toml|ini|cfg|conf|config|reg|properties|env|txt|log|md|rst|csv|rtf|pdf|docx?|docm|xls[xmb]?|ppt[xm]?|msg|eml|pst|ost|vsdx?|zip|gz|tgz|tar|bz2|xz|7z|rar|iso|img|vhdx?|vmdk|vmx|png|jpe?g|gif|bmp|ico|svg|webp|tiff?|mp[34]|wav|avi|mkv|ttf|sql|db|db3|sqlite3?|mdb|accdb|mdf|ldf|bak|tmp|temp|old|orig|swp|kdbx?|pfx|p12|pem|key|crt|cer|csr|der|pub|ppk|rdp|evtx?|etl|dmp|mdmp|hiv|hive|dit|sav|save|pcap(?:ng)?|cap|nmap|gnmap|nessus|out|lst|list|dic|hash(?:es)?|ntds|yar|yara|mof|admx|adml|pol|aas|theme|manifest|mui|pf|job)$`)
)

// loginProof is how a login is shown to be one.
type loginProof int

const (
	byForm    loginProof = iota // by its own form
	byLabel                     // a label: "User: "
	byCommand                   // a command, or a hash behind it
	byResult                    // "[+] X:"
)

type windowsLoginDetector struct{}

func (windowsLoginDetector) Detect(text string) ([]Detection, error) {
	var out []Detection
	add := func(start, end int, typ tokenstore.EntityType) {
		out = append(out, simpleDetection(start, end, text[start:end], typ))
	}
	// login adds the parts at m: domain, backslash, user.
	login := func(m []int) {
		dom, user := text[m[2]:m[3]], strings.TrimRight(text[m[6]:m[7]], ".-")
		if strings.HasPrefix(dom, tokenstore.TokenWinDomainPrefix) || strings.HasPrefix(user, tokenstore.TokenWinUserPrefix) || ownDomainTokenLabelRe.MatchString(strings.ToLower(dom)) {
			// Partly or wholly placeholders.
			if strings.HasPrefix(user, tokenstore.TokenWinUserPrefix) {
				return
			}
		} else if noWinDomain[strings.ToLower(dom)] {
			return
		} else if !strings.Contains(dom, ".") { // domainDetector has the others
			add(m[2], m[3], tokenstore.EntityWinDomain)
		}
		if user != "" && !commonAccounts[strings.ToLower(user)] {
			add(m[6], m[6]+len(user), tokenstore.EntityWinUser)
		}
	}
	if strings.Contains(text, `\`) {
		for _, w := range winLoginRes {
			for _, m := range w.re.FindAllStringSubmatchIndex(text, -1) {
				if m[7] < len(text) && text[m[7]] == '\\' && !endsWritten(text[m[7]:]) || isWrittenBreak(text, m, w.proof) {
					continue // a path goes on
				}
				if strings.ToLower(text[m[2]:m[3]]) == text[m[2]:m[3]] && fileNameRe.MatchString(text[m[6]:m[7]]) && strings.Contains(text[m[0]:m[2]], "path") {
					continue
				}
				login(m)
			}
		}
		for _, m := range capsLoginRe.FindAllStringSubmatchIndex(text, -1) {
			if standsAsLogin(text, m) {
				login(m)
			}
		}
		for _, m := range fqdnLoginRe.FindAllStringSubmatchIndex(text, -1) {
			dom := strings.ToLower(text[m[2]:m[3]])
			if _, parts, ok := domainReplacement(dom); !ok || filenameCollisionTLDs[parts.suffix] || isBuiltinHost(dom) || !standsAsLogin(text, m) || commonWords()[strings.ToLower(text[m[6]:m[7]])] {
				continue
			}
			login(m)
		}
	}
	if strings.Contains(text, "::") {
		for _, m := range netNTLMLoginRe.FindAllStringSubmatchIndex(text, -1) {
			login([]int{m[0], m[1], m[4], m[5], m[3], m[4], m[2], m[3]})
		}
	}
	return out, nil
}

// standsAsLogin reports whether the login at m ends like one, and is not a
// path, a file or an escape.
func standsAsLogin(text string, m []int) bool {
	if end := m[7]; end < len(text) {
		c := text[end]
		if c == '\\' && !endsWritten(text[end:]) || strings.IndexByte(" \t\r\n\"'`)],;:<|&\\", c) < 0 {
			return false
		}
	}
	return !isWrittenBreak(text, m, byForm) && !fileEndRe.MatchString(strings.TrimRight(text[m[6]:m[7]], ".-"))
}

// endsWritten reports whether rest, from a backslash on, is a written line
// break or quote.
func endsWritten(rest string) bool {
	rest = strings.TrimLeft(rest, `\`)
	return rest != "" && strings.IndexByte(`nrt"'`, rest[0]) >= 0 && (len(rest) == 1 || !isAlnumByte(rest[1]) || rest[0] == '"' || rest[0] == '\'')
}

// isWrittenBreak reports whether the backslash at m is rather that of a line
// break, a tab or another character, as in "ERROR\nfailed", than that of
// ACMEBANK\nwilson. How much that takes depends on what shows the login.
func isWrittenBreak(text string, m []int, proof loginProof) bool {
	dom, user := text[m[2]:m[3]], text[m[6]:m[7]]
	word := commonWords()[strings.ToLower(dom)]
	title := isASCIIUpper(dom[0]) && strings.ToUpper(dom) != dom
	if c := user[0]; c != 'n' && c != 'r' && c != 't' {
		return writtenCharRe.MatchString(user) && (proof <= byLabel || word)
	}
	rest := user[1:] // what follows the break, if it is one
	first := rest[:len(rest)-len(strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz"))]
	after := strings.TrimLeft(text[m[7]:], " \t")
	field := after != "" && (after[0] == ':' || after[0] == '=') // "\nrole: x"
	switch proof {
	case byResult:
		// The password follows at once; in "[+] Done\nresults: 5" it does not.
		return word && (title || m[7]+1 >= len(text) || strings.IndexByte(" \t\r\n\"'`\\", text[m[7]+1]) >= 0)
	case byCommand:
		return word && (title || field || commonAccounts[first]) || commonAccounts[strings.ToLower(dom)]
	}
	if word || len(dom) < 4 || first == "" || commonAccounts[first] || field && !strings.HasPrefix(after, ":") || field && len(after) > 1 && after[1] == ' ' {
		return true
	}
	if m[5]-m[4] == 2 || proof == byLabel && strings.ToUpper(dom) == dom {
		return false // JSON doubles the one of a login
	}
	return proof == byForm || len(first) < 4 || commonWords()[first]
}

func isASCIIUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// writtenCharRe is the rest of a "\x00" or "\u00f5".
var writtenCharRe = regexp.MustCompile(`^(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})`)

// isBuiltinHost reports whether a host is on the built-in allow list.
func isBuiltinHost(host string) bool {
	for _, list := range builtinAllowlists {
		for _, re := range list.patterns {
			if re.MatchString(host) {
				return true
			}
		}
	}
	return false
}

// isRareName reports whether a domain or user name can be searched for in
// any text: no word of a language, and not too short.
func isRareName(name string) bool {
	letters := strings.Trim(name, "$")
	return len(letters) >= 4 && !commonWords()[strings.ToLower(letters)] && !commonAccounts[strings.ToLower(letters)] && !noWinDomain[strings.ToLower(letters)] &&
		strings.ContainsFunc(letters, func(r rune) bool { return r < 0x80 && isASCIILetter(byte(r)) })
}
