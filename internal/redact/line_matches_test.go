package redact

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// The rules that read only some lines find what they find in the whole text.
func TestLineMatches_SameAsWholeText(t *testing.T) {
	lower := func(needles ...string) func(string) [][2]int {
		return func(text string) [][2]int { return linesWith(lowerASCII(text), needles...) }
	}
	backslash := func(text string) [][2]int { return linesWith(text, `\`) }
	hex16, hex32 := func(text string) [][2]int { return hexLines(text, 16) }, func(text string) [][2]int { return hexLines(text, 32) }
	colons := func(text string) [][2]int { return colonLines(text, 6) }
	rules := []struct {
		re    *regexp.Regexp
		lines func(string) [][2]int
	}{
		{passwordKeyRe, lower("pass", "pwd")}, {appSecretRe, lower(appSecretWords...)}, {machineKeyRe, lower(appSecretWords...)}, {passwordHashKeyRe, lower("hash")},
		{weakSecretRe, func(text string) [][2]int { return linesWith(text, "SECRET", "_KEY") }},
		{dcc2HashRe, hex32}, {mysqlHashRe, hex32}, {mssqlHashRe, hex32}, {secretsdumpPairRe, hex32}, {lmNTPairRe, hex32}, {hashFlagRe, hex32}, {domainUserHashRe, hex32}, {crackedNameRe, hex32},
		{crackedPwdumpRe, colons}, {crackedShadowRe, colons}, {crackedPasswdRe, colons},
		{winLoginLineRe, backslash}, {capsLoginRe, backslash}, {fqdnLoginRe, backslash}, {phoneWrappedRe, digitBreaks}, {intlWrappedRe, digitBreaks},
	}
	for _, f := range hashForms {
		rules = append(rules, struct {
			re    *regexp.Regexp
			lines func(string) [][2]int
		}{f.re, hex16})
	}
	for _, w := range winLoginRes {
		if !w.lines {
			rules = append(rules, struct {
				re    *regexp.Regexp
				lines func(string) [][2]int
			}{w.re, backslash})
		}
	}
	texts := compareTexts()
	if raceDetectorEnabled { // it takes ten times as long
		var some []string
		for i := 0; i < len(texts); i += 9 {
			some = append(some, texts[i])
		}
		texts = some
	}
	var all []string
	for i := 0; i < len(texts); i += 40 { // many lines in one text
		all = append(all, strings.Join(texts[i:min(len(texts), i+40)], "\n"))
	}
	h := testNT
	samples := []string{"client_secret=Xy7pQ2mN8vR4tL1z", `validationKey="` + h + h + `"`, "password_hash: " + h, "JWT_SECRET=supersecretkey123", "$DCC2$10240#jroe#" + h, "0x0100" + h + h[:16], "nxc smb x -H :" + h, `ACMEBANK\jroe:` + h,
		`ACMEBANK\svc_sql:Harbor!Lamp7`, "Rubeus.exe asktgt /rc4:" + h, "aes256_hmac (4096) : " + h + h, "NTHash: " + h, "NL$KM: " + h + h, "CREATE ROLE x PASSWORD 'md5" + h + "'", `Digest username="x", response="` + h + `"`, `[+] ACMEBANK\jroe ` + h, `User: ACMEBANK\jroe`,
		`runas /user:ACMEBANK\jroe cmd`, `[*] ACMEBANK\jroe:x`, "jroe:" + h + ":Harbor!Lamp7", "jroe:Harbor!Lamp7:1104:" + h + ":" + h + ":::", "jroe:Harbor!Lamp7:19000:0:99999:7:::", "jroe:Harbor!Lamp7:0:0:x:/root:/bin/sh", `x acmebank.com\jroe y`}
	for _, form := range []string{"%", "x\n%\ny", "%\r\n%", "12:%", " %\n\n", "a\n\n\n%"} {
		for _, s := range samples {
			all = append(all, strings.ReplaceAll(form, "%", s))
		}
		all = append(all, strings.ReplaceAll(form, "%", strings.Join(samples, "\n")))
	}
	all = append(all, "", "\n", "\n\n", "a", "Ünter pass=\u212aelvin1!\nPASSWORD: x1!y2zz\r\n", strings.Repeat("0", 64), "x\n"+strings.Repeat("ab", 16)+"\n", "415\n732-2671\n732-2671")
	found := make([]int, len(rules))
	for _, text := range all {
		for i, r := range rules {
			have := map[string]bool{}
			for _, m := range matchLines(r.re, text, r.lines(text)) {
				have[fmt.Sprint(m[2:])] = true
			}
			for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
				found[i]++
				if !have[fmt.Sprint(m[2:])] {
					t.Errorf("%.60s misses %q in %.200q", r.re, text[m[0]:m[1]], text)
				}
			}
		}
	}
	for i, r := range rules {
		if found[i] == 0 {
			t.Errorf("no text for %.80s", r.re)
		}
	}
}
