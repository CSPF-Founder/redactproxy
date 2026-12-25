package redact

import (
	"regexp"
	"strings"
)

// This file finds hashes and Kerberos keys by the label, the option or the
// line format of a tool next to them. Hex digits alone say nothing: a
// checksum looks the same.

// hashForm finds hashes as the first group of re.
type hashForm struct {
	needles []string // one of these is in the text, or re is not run
	re      *regexp.Regexp
}

const hexHash = `([0-9a-fA-F]{64}|[0-9a-fA-F]{32}|[0-9a-fA-F]{16})\b`

var hashForms = []hashForm{
	// Rubeus and mimikatz: /rc4:X, /aes256:X.
	{[]string{"/rc4", "/aes", "/ntlm", "/des", "/RC4", "/AES", "/NTLM"}, regexp.MustCompile(`(?i)(?:^|\s)/(?:rc4|ntlm|aes128|aes256|des)[:=]["']?` + hexHash)},
	// The key types of Kerberos: "rc4_hmac : X", "aes256_hmac (4096) : X",
	// "aes256-cts-hmac-sha1-96:X", "Using rc4_hmac hash: X".
	{[]string{"rc4", "aes", "des", "RC4", "AES", "DES"}, regexp.MustCompile(`(?i)\b(?:rc4[_-]hmac|(?:aes(?:128|256))(?:[_-]cts)?[_-]hmac|des[_-]cbc[_-]md[45])(?:[_-][a-z0-9]+){0,3}(?:[ \t]+hash)?["']?[ \t]*(?:\(\d+\)[ \t]*)?:[ \t]*["']?` + hexHash)},
	// "NT: X", "NTHash: X", "lm  - 0: X", "* DPAPI : X".
	{[]string{"NT", "nt", "LM", "lm", "Nt", "Lm", "DPAPI"}, regexp.MustCompile(`(?im)(?:^|[\s,;|{("'*\[])(?:(?:nt|lm|ntlm)(?:[ _-]?hash)?|dpapi)["']?[ \t]*(?:-[ \t]*\d+)?[:=][ \t]*["']?([0-9a-fA-F]{32})\b`)},
	{[]string{"NL$KM"}, regexp.MustCompile(`\bNL\$KM[ \t]*:[ \t]*(?:0x)?([0-9a-fA-F]{64,160})\b`)},
	// PostgreSQL's older form, and HTTP's digest login.
	{[]string{"rolpassword", "ROLE", "USER", "pg_"}, regexp.MustCompile(`(?:^|[\s'|])(md5[0-9a-f]{32})\b`)},
	{[]string{"Digest "}, regexp.MustCompile(`\bDigest [^\r\n]{0,600}?\bresponse="?([0-9a-f]{32})\b`)},
	// netexec, with a space: "[+] DOMAIN\user X".
	{[]string{"[+]"}, regexp.MustCompile(`\[\+\][ \t]+[^\s\\:]+\\{1,2}[^\s\\:]+[ \t]+([0-9a-fA-F]{32})\b`)},
}

// crackedLineRes are lines with a name, a cracked password (group "p") and
// more: hashcat --username --show, and john --show on a dump of Windows
// hashes, a shadow file and a passwd file.
var (
	crackedNameRe   = regexp.MustCompile(`(?m)^([^\s:/]{1,100}):([0-9a-fA-F]{32}):([^\r\n]{4,128}?)[ \t]*\r?$`)
	crackedPwdumpRe = regexp.MustCompile(`(?m)^[^\s:/]{1,100}:([^\r\n]{1,128}?):\d{1,10}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::`)
	crackedShadowRe = regexp.MustCompile(`(?m)^[\w.$-]{1,64}:([^\r\n]{4,128}?):\d{4,5}:\d*:\d*:\d*:\d*:\d*:[ \t]*\r?$`)
	crackedPasswdRe = regexp.MustCompile(`(?m)^[\w.$-]{1,64}:([^\r\n]{4,128}?):\d{1,10}:\d{1,10}:[^:\r\n]*:/[^:\r\n]*:/[^:\s]*[ \t]*\r?$`)
	johnGuessRe     = regexp.MustCompile(`(?m)^(\S{4,128})[ \t]+\(([\w.@\\$-]{1,64})\)[ \t]*\r?$`)
	johnRunningRe   = regexp.MustCompile(`Loaded \d+ password hash|guesses?:|\bjohn\b`)
	shadowNoLoginRe = regexp.MustCompile(`^(?:[*!x]+|[*!]+LK[*!]+|NP|\$.*|_.{19})$`)
)

func hashFormSpans(text string) (out [][2]int) {
	for _, f := range hashForms {
		if !containsAny(text, f.needles...) {
			continue
		}
		for _, m := range f.re.FindAllStringSubmatchIndex(text, -1) {
			out = append(out, [2]int{m[2], m[3]})
		}
	}
	for _, m := range crackedNames(text) {
		out = append(out, [2]int{m[4], m[5]})
	}
	return out
}

// crackedNames returns the matches of crackedNameRe whose last part is a
// password: "setup.exe:<md5>:1024" is a checksum.
func crackedNames(text string) (out [][]int) {
	if strings.Count(text, ":") < 2 {
		return nil
	}
	for _, m := range crackedNameRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		if fileEndRe.MatchString(name) && !strings.Contains(name, "@") || !looksLikePassword(text[m[6]:m[7]], false, inSentence) {
			continue
		}
		out = append(out, m)
	}
	return out
}

func crackedPasswords(text string) (out [][2]int) {
	for _, m := range crackedNames(text) {
		out = append(out, [2]int{m[6], m[7]})
	}
	if strings.Count(text, ":") >= 6 {
		for _, re := range []*regexp.Regexp{crackedPwdumpRe, crackedShadowRe, crackedPasswdRe} {
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				if val := text[m[2]:m[3]]; !shadowNoLoginRe.MatchString(val) && isLiteralPassword(val) {
					out = append(out, [2]int{m[2], m[3]})
				}
			}
		}
	}
	if strings.Contains(text, "(") && johnRunningRe.MatchString(text) {
		for _, m := range johnGuessRe.FindAllStringSubmatchIndex(text, -1) {
			if name := strings.ToLower(text[m[4]:m[5]]); looksLikePassword(text[m[2]:m[3]], false, inSentence) && (!commonWords()[name] || personNames[name] || commonAccounts[name]) {
				out = append(out, [2]int{m[2], m[3]})
			}
		}
	}
	return out
}
