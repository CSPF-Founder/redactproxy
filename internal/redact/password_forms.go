package redact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// This file holds one rule per further tool and file format that puts a
// password in a fixed place. Each is tied to the tool's name or a marker
// nothing else uses; see tool_credentials.go for the ones that need code.

// formValue is a value in the shell's or a config's quotes, or none. Each
// alternative is a group of its own.
const formValue = `(?:'([^'\n]{1,200})'|"([^"\n]{1,200})"|([^\s'"` + "`" + `;&|<>]{1,200}))`

// noteValue is one in what people write.
const noteValue = `(?:'([^'\n]{4,200})'|"([^"\n]{4,200})"|([^\s'"]\S*))`

// submatches finds a pattern as FindAllStringSubmatchIndex does.
type submatches func(text string) [][]int

// inLine is re for a pattern that matches within one line, on one with a word
// of needles in it, in small letters.
func inLine(expr string, needles ...string) submatches {
	r := regexp.MustCompile(expr)
	return func(text string) [][]int { return matchLines(r, text, linesWith(lowerASCII(text), needles...)) }
}

func re(expr string) submatches {
	r := regexp.MustCompile(expr)
	return func(text string) [][]int { return r.FindAllStringSubmatchIndex(text, -1) }
}

// passwordForm finds passwords as the first group that matched.
type passwordForm struct {
	needles []string // one of these is in the text, or find is not run
	find    submatches
	accept  func(val string) bool // nil: isLiteralPassword
	note    bool                  // stands in a sentence, whose "." is not part of it
}

var passwordForms = []passwordForm{
	// WordPress and other PHP: define('DB_PASSWORD', 'x'), keys and salts.
	{[]string{"define"}, re(`\bdefine\(\s*['"][A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|_KEY|_SALT)['"]\s*,\s*(?:'([^'\n]{4,200})'|"([^"\n]{4,200})")`), isConfigSecret, false},
	// .netrc.
	{[]string{"login"}, re(`\b(?:machine\s+\S+|default)\s+login\s+\S+\s+(?:account\s+\S+\s+)?password[ \t]+(\S+)`), nil, false},
	// Windows: xfreerdp /p:x, cmdkey /pass:x; rdesktop -p x.
	{[]string{"/p"}, re(`(?i)\b(?:[xw]freerdp3?|rdesktop|cmdkey|runas|mstsc)(?:\.exe)?\b[^\n]{0,400}?\s/p(?:ass(?:word)?)?:` + formValue), nil, false},
	{[]string{"rdesktop"}, re(`\brdesktop\b[^\n|;&]{0,300}?\s-p[ \t]+` + formValue), nil, false},
	// Samba: -U user%x.
	{[]string{"-U", "--user"}, re(`\b(?:smbclient|rpcclient|samba-tool|net|smbget|smbcacls|smbtree|wbinfo|ldbsearch)\b[^\n|;&]{0,400}?\s(?:-U|--user(?:name)?)[ \t=]*(?:'[^'%\n]+%([^'\n]+)'|"[^"%\n]+%([^"\n]+)"|[^\s%'"]+%` + formValue + `)`), nil, false},
	// net use \\h\s x /user:u, and /user:u x.
	{[]string{"/user:", "/USER:", "/User:"}, re(`(?i)\bnet(?:\.exe)?\s+use\s+(?:(?:[a-z]:|\*)\s+)?\\{2,8}[^\s]+\s+(?:'([^'\n]+)'|"([^"\n]+)"|([^\s/'"*][^\s'"]*))\s+/user:`), nil, false},
	{[]string{"/user:", "/USER:", "/User:"}, re(`(?i)\bnet(?:\.exe)?\s+use\b[^\n|&]{0,300}?\s/user:\S+[ \t]+(?:'([^'\n]+)'|"([^"\n]+)"|([^\s/'"*][^\s'"&|]*))`), nil, false},
	// PowerShell.
	{[]string{"ecureString", "ecurestring"}, re(`(?i)\bConvertTo-SecureString\s+(?:-(?:String|AsPlainText|Force)\s+)*(?:'([^'\n]{4,200})'|"([^"$\n]{4,200})")`), nil, false},
	// Windows autologon, as reg query and secretsdump print it.
	{[]string{"DefaultPassword"}, re(`(?i)\bDefaultPassword[ \t]+REG_SZ[ \t]+(\S[^\r\n]*)`), nil, false},
	{[]string{"DefaultPassword"}, re(`\[\*\] DefaultPassword[ \t]*\r?\n(?:\(Unknown User\)|[^\s:]{1,100}):([^\r\n]+)`), nil, false},
	// netsh wlan show profile key=clear.
	{[]string{"Key Content"}, re(`\bKey Content[ \t]*:[ \t]*(\S[^\r\n]*)`), nil, false},
	// curl -u user:x, quoted as a whole or not, also on an indented next line.
	{[]string{"curl"}, curlLogin, nil, false},
	// mysql -px, with nothing between.
	{[]string{"mysql", "mariadb"}, re(`\b(?:mysql(?:dump|admin|import|show)?|mariadb(?:-dump)?)\b[^\n|;&]{0,400}?\s-p` + formValue), nil, false},
	// .pgpass: host:port:database:user:x, on PostgreSQL's ports.
	{[]string{":54", ":64", "*:"}, re(`(?m)(?:^|[\s="'>|` + "`" + `])(?:[\w.-]+|\*):(?:54\d\d|6432|\*):[^\s:]+:[^\s:]+:((?:\\.|[^\s\\"'<>|` + "`" + `]){1,200})`), isPgpass, false},
	{[]string{"jdbc:oracle"}, re(`\bjdbc:oracle:(?:thin|oci8?):[^/\s'"@]+/([^@\s'"]+)@`), nil, false},
	// Oracle's tools: user/x@host.
	{[]string{"sqlplus", "sqlldr", "expdp", "impdp", "rman", "sqlcl"}, re(`\b(?:sqlplus(?:64)?|sqlldr|expdp|impdp|rman|sqlcl)(?:\.exe)?\b[^\n|;&]{0,200}?[\s='"][\w.$#]{1,64}/(?:"([^"\n]{1,200})"|'([^'\n]{1,200})'|([^\s@'"/][^\s'"]{0,199}))@`), nil, false},
	// ipsec.secrets.
	{[]string{"PSK"}, re(`:[ \t]*PSK[ \t]+(?:"([^"\n]+)"|'([^'\n]+)'|(0[xs][0-9A-Za-z+/=]{8,}))`), nil, false},
	// Cisco's reversible type 7.
	{[]string{" 7 "}, re(`(?i)\b(?:password|secret|key|key-string)[ \t]+7[ \t]+([0-9A-F]{6,})\b`), isHexSecret, false},
	// SNMP community names.
	{[]string{"snmp"}, re(`\bsnmp(?:walk|get|getnext|bulkwalk|bulkget|set|table|status|-check)\b[^\n|;&]{0,300}?\s-c[ \t]*` + formValue), isCommunity, false},
	// secretsdump, for an account with reversible encryption.
	{[]string{":CLEARTEXT:"}, re(`:CLEARTEXT:([^\r\n]{1,200})`), nil, false},
	// LAPS, old and new.
	{[]string{"dmPwd", "dmpwd", "DMPWD"}, re(`(?i)\bms-mcs-admpwd["']?[ \t]*[:=][ \t]*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'][^\r\n]*))`), nil, false},
	{[]string{"LAPS-", "laps-"}, re(`(?i)\bmslaps-password\b[^\r\n]{0,300}?\\?"p\\?"[ \t]*:[ \t]*\\?"([^"\\\r\n]+)`), nil, false},
	// kerbrute, hydra -V, nmap's brute scripts, Metasploit.
	{[]string{"VALID LOGIN"}, re(`\bVALID LOGIN[^:\r\n]{0,20}:[ \t]+[^\s:]+:(\S+)`), nil, false},
	{[]string{`- pass "`}, re(`"[ \t]+- pass "([^"\r\n]+)"`), nil, false},
	{[]string{"Valid credentials"}, re(`(?:^|[\s|])[^\s:]+:(\S+)[ \t]+(?:=>|-)[ \t]+Valid credentials`), nil, false},
	{[]string{"Success: '"}, re(`\bSuccess: '[^':\r\n]*:([^'\r\n]+)'`), nil, false},
	{[]string{"SMBPass", "SMBPASS", "smbpass"}, re(`(?i)\bsmbpass(?:[ \t]+=>)?[ \t]+` + formValue), nil, false},
	{[]string{"set ", "setg "}, re(`(?m)(?:^|[>;][ \t]*)setg?[ \t]+(?:PASSWORD|HttpPassword|DB_?PASS(?:WORD)?|BIND_?PASS(?:WORD)?)[ \t]+` + formValue), isLikelyPassword, true},
	// pypykatz, mimikatz.
	{[]string{"assword"}, re(`(?m)^[ \t]+password[ \t]+(\S+)[ \t]*\r?$`), isLikelyPassword, true},
	{[]string{"Credential"}, re(`(?m)^[ \t]*Credential[ \t]*:[ \t]*(\S+)[ \t]*\r?$`), isLikelyPassword, true},
	// Commands that set one.
	{[]string{" user ", " USER ", " User "}, re(`(?i)\bnet1?(?:\.exe)?[ \t]+user[ \t]+(?:"[^"\r\n]+"|[^\s/"]\S*)[ \t]+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s/"'*][^\s"]*))[ \t]+/(?:add|domain|active|y\b|expires|comment)`), nil, false},
	{[]string{" user ", " USER ", " User "}, re(`(?i)\bnet1?(?:\.exe)?[ \t]+user(?:[ \t]+/[a-z]+(?::\S+)?)+[ \t]+(?:"[^"\r\n]+"|[^\s/"]\S*)[ \t]+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s/"'*][^\s";&|]*))`), nil, false},
	{[]string{" user "}, re(`(?im)\bnet1?(?:\.exe)?[ \t]+user[ \t]+[^\s/"]\S*[ \t]+([^\s/"*]\S*)[ \t]*\r?$`), isLikelyPassword, true},
	{[]string{"-newpass", "-new-pass", "-computer-pass", "-machine-pass"}, re(`(?:^|\s)--?(?:new-?pass(?:word)?|computer-pass|machine-pass)(?:[ \t]+|=)` + formValue), isNewPassword, false},
	{[]string{"bloodyAD"}, re(`\bbloodyAD(?:\.py)?\b[^\r\n|;]{0,150}?[ \t]set password[ \t]+(?:'[^'\r\n]*'|"[^"\r\n]*"|\S+)[ \t]+` + formValue), nil, false},
	{[]string{"net rpc"}, re(`\bnet rpc (?:user )?password[ \t]+(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s-]\S*)[ \t]+` + formValue), isOptionValue, false},
	{[]string{"sexec", "SEXEC", "sExec"}, re(`(?i)\bpsexec(?:64)?(?:\.exe)?[ \t][^\r\n|]{0,150}?[ \t]-p[ \t]+` + formValue), isOptionValue, false},
	{[]string{"/rp", "/RP"}, re(`(?i)\bschtasks(?:\.exe)?\b[^\r\n|]{0,200}?[ \t]/rp[ \t]+` + formValue), nil, false},
	// What people write in descriptions and notes.
	{[]string{"ass", "PASS", "pw", "PW"}, inLine(`(?im)(?:^|[,;(/"'])[ \t]*(?:pass|pw)[ \t]*:[ \t]*`+noteValue, "pass", "pw"), isLikelyPassword, true},
	{[]string{"ass", "PASS", "pw", "PW"}, inLine(`(?i)\b(?:default|temp|temporary|initial|new|old|current|domain|admin|local)[ \t]+(?:pass|password|pw|pwd)[ \t:=]+`+noteValue, "pass", "pw"), isLikelyPassword, true},
	// Redis, sshpass.
	{[]string{"SSHPASS"}, re(`\bSSHPASS=` + formValue), isOptionValue, false},
	{[]string{"REDIS", "redis"}, re(`(?i)\bredis_?auth["']?[ \t]*[:=][ \t]*` + formValue), isOptionValue, false},
	{[]string{"redis-cli"}, re(`\bredis-cli\b[^\r\n|;]{0,100}?[ \t](?:-a|--pass)[ \t]+` + formValue), isOptionValue, false},
	// Letters alone behind a variable of the shell or a .env file.
	{[]string{"PASSWORD=", "PASSWD=", "PASS=", "PWD="}, re(`(?:^|[^A-Za-z0-9_])[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|PWD)=([A-Za-z]{8,64})(?:[^\w.(\[]|$)`), isMixedLetters, false},
	// The same in YAML, where names are written small as well. In code more
	// follows on the line: "password: XYZType;".
	{[]string{"assword:", "ASSWORD:", "asswd:", "ASSWD:", "ass:", "ASS:", "wd:", "WD:"}, inLine(`(?m)(?:^|[^A-Za-z0-9])(?:(?:[A-Za-z0-9]+[_-])*(?i:password|passwd|pwd)|(?:[A-Za-z0-9]+[_-])+(?i:pass)|[a-z0-9]+(?:Password|Passwd|Pwd|Pass)|[A-Z0-9]+(?:PASSWORD|PASSWD|PWD)|[a-z0-9]+(?:password|passwd)):[ \t]+([A-Za-z]{8,64})[ \t]*(?:\r?$|[ \t]#)`, "pass", "passwd", "pwd"), isMixedLetters, false},
	{[]string{"requirepass", "masterauth"}, re(`(?m)(?:^[ \t]*|--)(?:requirepass|masterauth)[ \t]+` + formValue), isOptionValue, false},
	{[]string{`"pass"`, "'pass'"}, re(`["']pass["'][ \t]*(?:=>|:)[ \t]*(?:"([^"\r\n]{4,200})"|'([^'\r\n]{4,200})')`), isLikelyQuoted, false},
	{[]string{"--pass="}, re(`(?:^|\s)--pass=(?:'([^'\n]{4,200})'|"([^"\n]{4,200})")`), isLikelyQuoted, false},
	// secretsdump's LSA secrets.
	{[]string{"plain_password_hex:", "dpapi_"}, re(`\b(?:plain_password_hex|dpapi_(?:machine|user)key):(?:0x)?([0-9a-fA-F]{32,})\b`), isHexSecret, false},
	{[]string{"otpauth:"}, re(`\botpauth://[^\s"'<>]*?[?&]secret=([A-Za-z2-7]{8,})`), nil, false},
	// Jenkins' encrypted secrets, which its master key opens.
	{[]string{"{AQAAABAAAA"}, re(`\{(AQAAABAAAA[A-Za-z0-9+/]{8,}={0,2})\}`), nil, false},
	// Docker's config.json: base64 of user:x.
	{[]string{`"auth"`}, re(`"auth"[ \t]*:[ \t]*"([A-Za-z0-9+/]{8,}={0,2})"`), isDockerAuth, false},
}

var (
	curlRe      = regexp.MustCompile(`\bcurl(?:\.exe)?\b`)
	curlLoginRe = regexp.MustCompile(`\s(?:-[a-zA-Z]*[uU]|--user|--proxy-user)(?:[ \t]+|=)?(?:'[^':\n]*:([^'\n]+)'|"[^":\n]*:([^"\n]+)"|[^\s:'"]+:(?:'([^'\n]+)'|"([^"\n]+)"|([^\s'"]+)))`)
	// curlEndRe is what ends a command: a pipe, a ";", or a line break
	// with no indented line after it.
	curlEndRe = regexp.MustCompile(`[|;]|\n(?:[^ \t]|$)`)
)

// curlLogin finds the login options of curl commands. Each belongs to the
// nearest curl before it, so no text is read again for every curl, as one
// pattern for the whole command did.
func curlLogin(text string) (out [][]int) {
	curls := curlRe.FindAllStringIndex(text, -1)
	next := 0
	for _, m := range curlLoginRe.FindAllStringSubmatchIndex(text, -1) {
		for next < len(curls) && curls[next][1] <= m[0] {
			next++
		}
		if next == 0 {
			continue
		}
		// With the space before the option: it may be the indent.
		if between := text[curls[next-1][1] : m[0]+1]; len(between) <= 600 && !curlEndRe.MatchString(between+"-") {
			out = append(out, m)
		}
	}
	return out
}

func formPasswords(text string) (out [][2]int) {
	for _, f := range passwordForms {
		if !containsAny(text, f.needles...) {
			continue
		}
		accept := f.accept
		if accept == nil {
			accept = isLiteralPassword
		}
		for _, m := range f.find(text) {
			for g := 2; g < len(m); g += 2 {
				if m[g] < 0 {
					continue
				}
				start, end := m[g], m[g+1]
				if q := text[start-1]; q != '\'' && q != '"' {
					end = valueEnd(text, start, end)
				}
				for end > start && (text[end-1] == ' ' || text[end-1] == '\t') {
					end--
				}
				if q := text[start-1]; q != '\'' && q != '"' {
					end = withoutBracket(text, start, end)
					// The sentence's own, in what people write.
					for end > start+1 && (strings.IndexByte(",;", text[end-1]) >= 0 || f.note && strings.IndexByte(".:)*", text[end-1]) >= 0) {
						end--
					}
				}
				if start < end && accept(text[start:end]) {
					out = append(out, [2]int{start, end})
				}
				break
			}
		}
	}
	return out
}

// isLikelyPassword is for a place where another word can stand as well: the
// value has to look like a password.
func isLikelyPassword(val string) bool { return looksLikePassword(val, false, inSentence) }

func isLikelyQuoted(val string) bool { return looksLikePassword(val, true, inSentence) }

// longWordRe is a stretch of small letters that random ones hardly have, and
// names in code do: "getUserPassword".
var longWordRe = regexp.MustCompile(`[a-z]{4}`)

// isMixedLetters reports whether letters are random ones, not a name.
func isMixedLetters(val string) bool {
	capitals := len(val) - len(strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return -1
		}
		return r
	}, val))
	if capitals < 3 || len(val)-capitals < 3 {
		return false
	}
	return !longWordRe.MatchString(val) || !hasWords(val)
}

// namePartRe is a part of a name: "HTTP", "Server", "get".
var namePartRe = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)

// hasWords reports whether letters are in parts that can be words. Random
// ones change between capital and small all the time, and leave parts
// without a vowel.
func hasWords(letters string) bool {
	changes, noVowel := 0, 0
	for i := 1; i < len(letters); i++ {
		if (letters[i] < 'a') != (letters[i-1] < 'a') {
			changes++
		}
	}
	for _, m := range namePartRe.FindAllStringIndex(letters, -1) {
		part := letters[m[0]:m[1]]
		if part[len(part)-1] < 'a' && m[1] < len(letters) {
			part = part[:len(part)-1] // the "S" of "HTTPServer"
		}
		if part != "" && !strings.ContainsAny(part, "aeiouyAEIOUY") {
			noVowel++
		}
	}
	return noVowel < 2 || changes*10 < len(letters)*3
}

// isOptionValue leaves out a variable, and the next option.
func isOptionValue(val string) bool {
	return isLiteralPassword(val) && val[0] != '-' && !variableRe.MatchString(val)
}

// isNewPassword leaves out what people write about the option.
func isNewPassword(val string) bool { return isOptionValue(val) && !optionWords[strings.ToLower(val)] }

// withoutBracket returns the end of the unquoted value text[start:end]
// without a ")" that closes what the command stands in: "Bash(x -p y)".
func withoutBracket(text string, start, end int) int {
	for end > start && text[end-1] == ')' && !strings.Contains(text[start:end], "(") {
		end--
	}
	return end
}

// isTemplateVar matches a variable of a template: "{password}", "%s".
var isTemplateVar = regexp.MustCompile(`^(?:\{\w+\}|%[sdvq]|\[[\w ]+\])$`)

// isConfigSecret is isLiteralPassword for a value in a config file, where
// the sample text of wp-config stands until it is filled in.
func isConfigSecret(val string) bool {
	return isLiteralPassword(val) && !isTemplateVar.MatchString(val) &&
		!strings.HasPrefix(val, "put your unique phrase") && !strings.HasSuffix(val, "_here")
}

// isPgpass leaves out the ages in a line of /etc/shadow for an account
// without a password: "daemon:*:19000:0:99999:7:::".
func isPgpass(val string) bool {
	return isLiteralPassword(val) && !shadowAgesRe.MatchString(val)
}

var shadowAgesRe = regexp.MustCompile(`^\d*:\d*:\d*:\d*:\d*$`)

// isHexSecret accepts hex of any length, but for all zeros or the like.
func isHexSecret(val string) bool { return strings.Trim(val, val[:1]) != "" }

// isDockerAuth accepts base64 of "user:x", not of a URL.
func isDockerAuth(val string) bool {
	decoded, err := base64.StdEncoding.DecodeString(val)
	return err == nil && isBasicCredential(val) && !strings.Contains(string(decoded), "://")
}

// isCommunity leaves out the names every device ships with.
func isCommunity(val string) bool {
	switch strings.ToLower(val) {
	case "public", "private", "community":
		return false
	}
	return isLiteralPassword(val)
}
