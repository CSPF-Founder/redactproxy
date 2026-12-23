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

// passwordForm finds passwords as the first group that matched.
type passwordForm struct {
	needles []string // one of these is in the text, or re is not run
	re      *regexp.Regexp
	accept  func(val string) bool // nil: isLiteralPassword
}

var passwordForms = []passwordForm{
	// WordPress and other PHP: define('DB_PASSWORD', 'x'), keys and salts.
	{[]string{"define"}, regexp.MustCompile(`\bdefine\(\s*['"][A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|_KEY|_SALT)['"]\s*,\s*(?:'([^'\n]{4,200})'|"([^"\n]{4,200})")`), isConfigSecret},
	// .netrc.
	{[]string{"login"}, regexp.MustCompile(`\b(?:machine\s+\S+|default)\s+login\s+\S+\s+(?:account\s+\S+\s+)?password[ \t]+(\S+)`), nil},
	// Windows: xfreerdp /p:x, cmdkey /pass:x; rdesktop -p x.
	{[]string{"/p"}, regexp.MustCompile(`(?i)\b(?:[xw]freerdp3?|rdesktop|cmdkey|runas|mstsc)(?:\.exe)?\b[^\n]{0,400}?\s/p(?:ass(?:word)?)?:` + formValue), nil},
	{[]string{"rdesktop"}, regexp.MustCompile(`\brdesktop\b[^\n|;&]{0,300}?\s-p[ \t]+` + formValue), nil},
	// Samba: -U user%x.
	{[]string{"-U", "--user"}, regexp.MustCompile(`\b(?:smbclient|rpcclient|samba-tool|net|smbget|smbcacls|smbtree|wbinfo|ldbsearch)\b[^\n|;&]{0,400}?\s(?:-U|--user(?:name)?)[ \t=]*['"]?[^\s%'"]+%([^\s'"]+)`), nil},
	// net use \\h\s x /user:u, and /user:u x.
	{[]string{"/user:", "/USER:", "/User:"}, regexp.MustCompile(`(?i)\bnet(?:\.exe)?\s+use\s+(?:(?:[a-z]:|\*)\s+)?\\{2,8}[^\s]+\s+(?:'([^'\n]+)'|"([^"\n]+)"|([^\s/'"*][^\s'"]*))\s+/user:`), nil},
	{[]string{"/user:", "/USER:", "/User:"}, regexp.MustCompile(`(?i)\bnet(?:\.exe)?\s+use\b[^\n|&]{0,300}?\s/user:\S+[ \t]+(?:'([^'\n]+)'|"([^"\n]+)"|([^\s/'"*][^\s'"&|]*))`), nil},
	// PowerShell.
	{[]string{"ecureString", "ecurestring"}, regexp.MustCompile(`(?i)\bConvertTo-SecureString\s+(?:-(?:String|AsPlainText|Force)\s+)*(?:'([^'\n]{4,200})'|"([^"$\n]{4,200})")`), nil},
	// Windows autologon, as reg query and secretsdump print it.
	{[]string{"DefaultPassword"}, regexp.MustCompile(`(?i)\bDefaultPassword[ \t]+REG_SZ[ \t]+(\S[^\r\n]*)`), nil},
	{[]string{"DefaultPassword"}, regexp.MustCompile(`\[\*\] DefaultPassword[ \t]*\r?\n(?:\(Unknown User\)|[^\s:]{1,100}):([^\r\n]+)`), nil},
	// netsh wlan show profile key=clear.
	{[]string{"Key Content"}, regexp.MustCompile(`\bKey Content[ \t]*:[ \t]*(\S[^\r\n]*)`), nil},
	// curl -u user:x, quoted as a whole or not, also on an indented next line.
	{[]string{"curl"}, regexp.MustCompile(`\bcurl(?:\.exe)?\b(?:[^\n|;]|\r?\n[ \t]+){0,600}?\s(?:-[a-zA-Z]*[uU]|--user|--proxy-user)(?:[ \t]+|=)?(?:'[^':\n]*:([^'\n]+)'|"[^":\n]*:([^"\n]+)"|[^\s:'"]+:([^\s'"]+))`), nil},
	// mysql -px, with nothing between.
	{[]string{"mysql", "mariadb"}, regexp.MustCompile(`\b(?:mysql(?:dump|admin|import|show)?|mariadb(?:-dump)?)\b[^\n|;&]{0,400}?\s-p` + formValue), nil},
	// .pgpass: host:port:database:user:x, on PostgreSQL's ports.
	{[]string{":54", ":64", "*:"}, regexp.MustCompile(`(?m)(?:^|[\s="'>|` + "`" + `])(?:[\w.-]+|\*):(?:54\d\d|6432|\*):[^\s:]+:[^\s:]+:((?:\\.|[^\s\\"'<>|` + "`" + `]){1,200})`), nil},
	{[]string{"jdbc:oracle"}, regexp.MustCompile(`\bjdbc:oracle:(?:thin|oci8?):[^/\s'"@]+/([^@\s'"]+)@`), nil},
	// ipsec.secrets.
	{[]string{"PSK"}, regexp.MustCompile(`:[ \t]*PSK[ \t]+(?:"([^"\n]+)"|'([^'\n]+)'|(0[xs][0-9A-Za-z+/=]{8,}))`), nil},
	// Cisco's reversible type 7.
	{[]string{" 7 "}, regexp.MustCompile(`(?i)\b(?:password|secret|key|key-string)[ \t]+7[ \t]+([0-9A-F]{6,})\b`), isHexSecret},
	// SNMP community names.
	{[]string{"snmp"}, regexp.MustCompile(`\bsnmp(?:walk|get|getnext|bulkwalk|bulkget|set|table|status|-check)\b[^\n|;&]{0,300}?\s-c[ \t]*` + formValue), isCommunity},
	// secretsdump's LSA secrets.
	{[]string{"plain_password_hex:", "dpapi_"}, regexp.MustCompile(`\b(?:plain_password_hex|dpapi_(?:machine|user)key):(?:0x)?([0-9a-fA-F]{32,})\b`), isHexSecret},
	{[]string{"otpauth:"}, regexp.MustCompile(`\botpauth://[^\s"'<>]*?[?&]secret=([A-Za-z2-7]{8,})`), nil},
	// Jenkins' encrypted secrets, which its master key opens.
	{[]string{"{AQAAABAAAA"}, regexp.MustCompile(`\{(AQAAABAAAA[A-Za-z0-9+/]{8,}={0,2})\}`), nil},
	// Docker's config.json: base64 of user:x.
	{[]string{`"auth"`}, regexp.MustCompile(`"auth"[ \t]*:[ \t]*"([A-Za-z0-9+/]{8,}={0,2})"`), isDockerAuth},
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
		for _, m := range f.re.FindAllStringSubmatchIndex(text, -1) {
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
				if start < end && accept(text[start:end]) {
					out = append(out, [2]int{start, end})
				}
				break
			}
		}
	}
	return out
}

// isTemplateVar matches a variable of a template: "{password}", "%s".
var isTemplateVar = regexp.MustCompile(`^(?:\{\w+\}|%[sdvq]|\[[\w ]+\])$`)

// isConfigSecret is isLiteralPassword for a value in a config file, where
// the sample text of wp-config stands until it is filled in.
func isConfigSecret(val string) bool {
	return isLiteralPassword(val) && !isTemplateVar.MatchString(val) &&
		!strings.HasPrefix(val, "put your unique phrase") && !strings.HasSuffix(val, "_here")
}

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
