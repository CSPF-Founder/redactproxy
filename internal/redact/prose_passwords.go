package redact

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file finds passwords in sentences and in "pass=" and "pw=" parameters. There
// is no label right before the value there, and a password found once is
// hidden everywhere after, so the value has to look like a password: a
// word, a name or an algorithm ("Base64", "OAuth2") never counts.

const proseValue = `(?:"([^"\s]{6,128})"|'([^'\s]{6,128})'|` + "`([^`\\s]{6,128})`" + `|\*\*([^*\s]{6,128})\*\*|([^\s"'` + "`" + `]{6,128}))`

var (
	proseIsRe = regexp.MustCompile(`(?i)\b(?:password|passphrase|passwd)(?:[ \t]+(?:for|of|to)[ \t]+[\w.@\\$'"` + "`" + `-]{1,64}(?:[ \t]+(?:user|account))?)?[ \t]+(?:is|was|turned out to be|became|changed to|set to|reset to)(?:[ \t]*:[ \t]*|[ \t]+)(?:now[ \t]+|still[ \t]+|simply[ \t]+|just[ \t]+)?` + proseValue)
	proseOfRe = regexp.MustCompile(`(?i)\b(?:password|passphrase)[ \t]+of[ \t]+` + proseValue)
	// "logged in with X", "logged in with user:X", "logged in as user:X". After
	// "as" stands a user.
	proseWithRe = regexp.MustCompile(`(?i)\b(?:log(?:ged|s|ging)?[ -]?(?:in|on)|login|authenticate[ds]?|authenticating|signed in|sign in|credentials?)[ \t]+(?:(?:with|using)[ \t]+(?:[\w.\\-]{1,64}:)?|as[ \t]+[\w.\\-]{1,64}:)` + proseValue)
	passParamRe = regexp.MustCompile(`(?im)(?:^[+-]?|[\s"'?&;,{(]|(?:^|[\s"'])--)(?:pass|pw)=([^\s"'&;,<>` + "`" + `]{6,200})`)
)

// strongRe is a symbol that stands in passwords and hardly ever in names.
var strongRe = regexp.MustCompile(`[!#$%^&*+=?~@]`)

// termRe is a technical term with digits in it: "SHA256-hashed", "UTF-8",
// "CVE-2024-1234", "x86_64".
var termRe = regexp.MustCompile(`(?i)^(?:sha|md|aes|des|3des|rc|rsa|dsa|ecdsa|ed|base|b|utf|ucs|iso|argon|bcrypt|scrypt|pbkdf|ntlm|net-?ntlm|lm|krb|kerberos|tls|ssl|ssh|http|h|ipv|smb|oauth|oidc|saml|ws|wpa|wep|ldap|cve-|cwe-|ms|kb|rfc|x|win(?:dows)?|office|exchange|server|php|python|java|node|log4j|v|version)[-_ ]?\d+(?:[-_.][a-z0-9]+)*$`)

// wordNumberRe is a word with a number of three or four digits behind it,
// "admin123" or "summer2024". Fewer digits also count things: "step2".
var wordNumberRe = regexp.MustCompile(`^[A-Za-z]{4,}\d{3,4}$`)

// noPasswordRes are other things with digits or symbols in them.
var noPasswordRes = []*regexp.Regexp{
	// A name in code: "self.passwordV2", "$cfg->pass1", "Config::PASS_2".
	regexp.MustCompile(`^\$?[A-Za-z_]\w*(?:(?:\.|->|::)[A-Za-z_]\w*)+$`),
	// A setting: "max_len=128", "env:DB_PASS_V2".
	regexp.MustCompile(`^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)*=[\w.]*|(?:env|file|vault|secret|var):[\w./-]+)$`),
	// Something with the name of an algorithm in it: "Argon2id-derived",
	// "HMAC-SHA256-signed", "2FA+SMS".
	regexp.MustCompile(`(?i)(?:^|[-_+/.:])(?:argon2(?:id?|d)?|hmac|pbkdf2|sha-?\d+|md5|aes-?\d*|rsa-?\d*|x25519|curve25519|ed25519|ecdsa|bcrypt\d?|scrypt|ntlmv?\d?|kerberos\d?|chacha20|rc4|3?des|base64|2fa|mfa|totp|oauth2?)(?:[-_+/.@:]|$)`),
	// An email address, or a name in that form.
	regexp.MustCompile(`^[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}$`),
	// An amount: "12+chars", "100%-random".
	regexp.MustCompile(`^\d+[+%]-?[a-z]+$`),
	// A compiler's pass.
	regexp.MustCompile(`^(?:[A-Z][a-z0-9]+)+Pass\d*$`),
}

const (
	inSentence = iota // "password is X"
	afterWith         // "logged in with X", "password of X": X is a name more often
	inParam           // "pass=X"
)

// looksLikePassword reports whether val, taken from text around it alone,
// is a password.
func looksLikePassword(val string, quoted bool, where int) bool {
	if !isLiteralPassword(val) || termRe.MatchString(val) || isTemplateVar.MatchString(val) || variableRe.MatchString(val) ||
		strings.Contains(val, "://") || strings.ContainsAny(val[:1], `\.-<([{$`) || strings.ContainsAny(val, "()[]{}<>|") {
		return false
	}
	for _, re := range noPasswordRes {
		if re.MatchString(val) {
			return false
		}
	}
	if user, _, ok := strings.Cut(val, "@"); ok && where == afterWith && commonAccounts[strings.ToLower(user)] {
		return false // "logged in with root@web01"
	}
	var lower, upper, digit, letters int
	for _, r := range val {
		switch {
		case unicode.IsLower(r):
			lower, letters = 1, letters+1
		case unicode.IsUpper(r):
			upper, letters = 1, letters+1
		case unicode.IsDigit(r):
			digit = 1
		}
	}
	strong := 0
	if strongRe.MatchString(val) {
		strong = 1
	}
	if letters < 3 || digit+strong == 0 {
		return false
	}
	classes := lower + upper + digit + strong
	n := utf8.RuneCountInString(val)
	if count, _, ok := strings.Cut(val, ":"); ok && strings.Trim(count, "0123456789") == "" {
		return false // "pass=1:stats=x.log" of x264
	}
	switch {
	case strong == 1 && digit == 1:
		return true
	case where == inParam:
		return classes >= 3 && n >= 8 || strong == 1 && classes >= 3
	case quoted:
		return where == inSentence || classes >= 3 && n >= 8
	case where == inSentence:
		return n >= 8 && (classes >= 3 || wordNumberRe.MatchString(val))
	}
	return strong == 1 && classes >= 3
}

func prosePasswords(text string) (out [][2]int) {
	scan := func(re *regexp.Regexp, where int, needles ...string) {
		if !containsAny(text, needles...) {
			return
		}
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			for g := 2; g < len(m); g += 2 {
				if m[g] < 0 {
					continue
				}
				start, end := m[g], m[g+1]
				quoted := where != inParam && g < len(m)-2
				if !quoted {
					end = withoutBracket(text, start, valueEnd(text, start, end))
				}
				if !quoted && where != inParam {
					// The sentence's own punctuation. "!" and "?" stay: they
					// end many passwords.
					for end > start && strings.IndexByte(".,;:)*", text[end-1]) >= 0 {
						end--
					}
				}
				if start < end && looksLikePassword(text[start:end], quoted, where) {
					out = append(out, [2]int{start, end})
				}
				break
			}
		}
	}
	scan(proseIsRe, inSentence, "assword", "ASSWORD", "assphrase", "asswd")
	scan(proseOfRe, afterWith, "assword", "assphrase")
	scan(proseWithRe, afterWith, " with ", " using ", " as ")
	scan(passParamRe, inParam, "pass=", "PASS=", "Pass=", "pw=", "PW=", "Pw=")
	return out
}
