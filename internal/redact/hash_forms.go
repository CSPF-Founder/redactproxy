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
	crackedNameRe   = regexp.MustCompile(`(?m)^(?:[^\s:]{1,200}:){0,2}?([^\s:/]{1,100}):([0-9a-fA-F]{32}):([^\r\n]{4,128}?)[ \t]*\r?$`)
	crackedPwdumpRe = regexp.MustCompile(`(?m)^([^\s:]{1,200}):([^\r\n]{1,128}?):\d{1,10}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::`)
	crackedShadowRe = regexp.MustCompile(`(?m)^([^\s:]{1,200}):([^\r\n]{4,128}?):\d{4,5}:\d*:\d*:\d*:\d*:\d*:[ \t]*\r?$`)
	crackedPasswdRe = regexp.MustCompile(`(?m)^([^\s:]{1,200}):([^\r\n]{4,128}?):\d{1,10}:\d{1,10}:[^:\r\n]*:/[^:\r\n]*:/[^:\s]*[ \t]*\r?$`)
	johnGuessRe     = regexp.MustCompile(`(?m)^(\S{4,128})[ \t]+\(([\w.@\\$-]{1,64})\)[ \t]*\r?$`)
	johnRunningRe   = regexp.MustCompile(`Loaded \d+ password hash|guesses?:|\bjohn\b`)
	shadowNoLoginRe = regexp.MustCompile(`^(?:[*!x]+|[*!]+LK[*!]+|NP|\$.*|_.{19})$`)
)

func hashFormSpans(text string) (out [][2]int) {
	lines := hexLines(text, 16)
	if len(lines) == 0 {
		return nil
	}
	for _, f := range hashForms {
		if !containsAny(text, f.needles...) {
			continue
		}
		for _, m := range matchLines(f.re, text, lines) {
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
	for _, m := range matchLines(crackedNameRe, text, hexLines(text, 32)) {
		name := text[m[2]:m[3]]
		if fileEndRe.MatchString(name) && !strings.Contains(name, "@") || !looksLikePassword(text[m[6]:m[7]], false, inSentence) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// linePrefixRe is what stands in front of a line of a dump: the number of the
// line, a file, a path, an address, a host.
var linePrefixRe = regexp.MustCompile(`(?i)^(?:\d+|.*/.*|\d{1,3}(?:\.\d{1,3}){3}|(?:etc-?)?(?:passwd|shadow|sam|ntds|system|security|dump|hashes|secrets|lsass)(?:[-_.]\w+)*|(?:web|db|dc|srv|fs|ws|pc|host|server|sql|mail|app|file|win|vm|node|desktop|laptop)-?\w*\d+)$`)

// crackedStart returns where the password starts in a line "name:password:"
// that matched as m, with the name as group 1 and the rest as group 2. The
// name may be no name but a prefix of the line, and the user what follows;
// ok is false if there is no password then. first counts the names.
func crackedStart(text string, m []int, first map[string]int) (start int, ok bool) {
	name, start := text[m[2]:m[3]], m[4]
	for range 2 {
		rest := text[start:m[5]]
		user, last, more := strings.Cut(rest, ":")
		if more && shadowNoLoginRe.MatchString(last[strings.LastIndexByte(last, ':')+1:]) {
			return 0, false // "label:root:x"
		}
		if !linePrefixRe.MatchString(name) && !fileEndRe.MatchString(name) && first[name] < 2 {
			break
		}
		if !more {
			return 0, false // "12:root", and no password
		}
		name, start = user, start+len(user)+1
		first = nil
	}
	return start, !commonAccounts[strings.ToLower(text[start:m[5]])]
}

func crackedPasswords(text string) (out [][2]int) {
	for _, m := range crackedNames(text) {
		out = append(out, [2]int{m[6], m[7]})
	}
	if lines := colonLines(text, 6); len(lines) > 0 {
		for _, re := range []*regexp.Regexp{crackedPwdumpRe, crackedShadowRe, crackedPasswdRe} {
			matches := matchLines(re, text, lines)
			first := map[string]int{}
			for _, m := range matches {
				first[text[m[2]:m[3]]]++
			}
			for _, m := range matches {
				start, ok := crackedStart(text, m, first)
				if val := text[start:m[5]]; ok && !shadowNoLoginRe.MatchString(val) && isLiteralPassword(val) {
					out = append(out, [2]int{start, m[5]})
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
