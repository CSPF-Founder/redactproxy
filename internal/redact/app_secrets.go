package redact

import (
	"regexp"
	"strings"
	"unicode"
)

// This file finds the secrets of applications by the names they have in
// .env files and configs: JWT_SECRET, ENCRYPTION_KEY, refresh_token. A bare
// "secret" or "token" is not enough, and the value has to be generated or
// look like a password.

var (
	appSecretRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:(?i:(?:[a-z0-9]+_)+secret(?:_key)?(?:_base)?|(?:[a-z0-9]+_)*(?:encryption|encrypt|signing|master|private|hmac|jwt|cookie|session|webhook|crypto|cipher)_key|secret_key_base|refresh_token|id_token)|(?:[a-z0-9]+[A-Z][a-z]+)*[a-z0-9]+Secret|refreshToken|(?:encryption|signing|master|jwt)Key)` +
		`["']?[ \t]*(?:=>|[:=])[ \t]*["']?([A-Za-z0-9_+/=.!@#$%^&*~-]{12,300})`)
	// machineKeyRe is ASP.NET's, which makes a forged ViewState run code.
	machineKeyRe = regexp.MustCompile(`(?i)\b(?:validation|decryption)Key=["']([0-9a-f]{32,256})["']`)
)

// codeNumberedRe is a name in code: "encryptionKey1024".
var codeNumberedRe = regexp.MustCompile(`^[a-z]{2,}(?:[A-Z][a-z]{2,})+\d{0,4}$`)

// nextFieldRe is the next field of a query.
var nextFieldRe = regexp.MustCompile(`&[A-Za-z_][\w.-]*=`)

func appSecrets(text string) (out [][2]int) {
	if containsAny(text, "ecret", "ECRET", "_key", "_KEY", "Key", "_token", "_TOKEN", "Token") {
		for _, m := range appSecretRe.FindAllStringSubmatchIndex(text, -1) {
			end := m[3]
			if loc := nextFieldRe.FindStringIndex(text[m[2]:end]); loc != nil {
				end = m[2] + loc[0] // "client_secret=x&grant_type=y"
			}
			for end > m[2] && text[end-1] == '.' {
				end-- // of the sentence
			}
			if isGenerated(text[m[2]:end]) {
				out = append(out, [2]int{m[2], end})
			}
		}
		for _, m := range machineKeyRe.FindAllStringSubmatchIndex(text, -1) {
			out = append(out, [2]int{m[2], m[3]})
		}
	}
	return out
}

// isGenerated reports whether the value of a secret is one, and not a name,
// a path or a variable.
func isGenerated(val string) bool {
	if codeNumberedRe.MatchString(val) || variableRe.MatchString(val) || strings.ContainsAny(val[:1], "$/.{%") || strings.HasPrefix(val, "arn") {
		return false
	}
	for _, re := range noPasswordRes[:2] {
		if re.MatchString(val) {
			return false
		}
	}
	var lower, upper, digit int
	for _, r := range val {
		switch {
		case unicode.IsLower(r):
			lower++
		case unicode.IsUpper(r):
			upper++
		case unicode.IsDigit(r):
			digit++
		}
	}
	if digit == 0 || lower+upper < 3 {
		return false
	}
	if isHex(val) {
		return len(val) >= 32
	}
	if lower > 0 && upper > 0 {
		return true
	}
	// "my-app-secret-2024" is a name; one long run is not.
	return strings.ContainsAny(val, "!@#$%^&*~+") || !strings.ContainsAny(val, "_-./=") && len(val) >= 20
}
