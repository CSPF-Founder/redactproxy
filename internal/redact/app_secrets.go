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

// weakSecretRe is a secret of an application by a name in capitals, as in a
// .env file. People choose these, so a weak one counts as well.
var weakSecretRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:[A-Z0-9]+_)+SECRET(?:_KEY)?(?:_BASE)?|(?:[A-Z0-9]+_)*(?:JWT|SIGNING|ENCRYPTION|SESSION|COOKIE|HMAC|MASTER)_KEY)["']?[ \t]*(?:=>|[:=])[ \t]*(?:"([^"\s]{8,200})"|'([^'\s]{8,200})'|([^\s"'` + "`" + `;,&<>|]{8,200}))`)

// secretNameRe is a variable that holds the name of a secret somewhere else.
var secretNameRe = regexp.MustCompile(`(?:^|_)(?:TLS|SSL|K8S|KUBE|KUBERNETES|IMAGE|PULL|IMAGEPULL|SEALED|INGRESS|EXTERNAL|DOCKER|REGISTRY|CERT)_SECRET$`)

// sampleSecretRe is what stands for a secret until one is filled in.
var sampleSecretRe = regexp.MustCompile(`(?i)change[-_]?(?:me|this|it)|your[-_]|^your|example|sample|placeholder|replace|insert|todo|fixme|dummy|x{4}|^random|generate|_here$|-here$`)

// callRe is a call or a number in code: "getSecretV2()", "0xc000018a".
var callRe = regexp.MustCompile(`^[A-Za-z_][\w.:]*\(.*\)[.;,]?$|^0x[0-9a-fA-F]+[uUlL]*$`)

// isWeakSecret reports whether val, behind such a name, is a secret: it has a
// digit or a symbol, and is no sample, no path and no name in code.
func isWeakSecret(val string) bool {
	if !isLiteralPassword(val) || isPasswordCode(val) || callRe.MatchString(val) || variableRe.MatchString(val) || isTemplateVar.MatchString(val) || sampleSecretRe.MatchString(val) ||
		codeNumberedRe.MatchString(val) || isTypeName(val) || termRe.MatchString(val) || strings.Contains(val, "://") || strings.ContainsAny(val[:1], "$/.{%<(@-") ||
		strings.HasPrefix(val, "arn:") || val == strings.ToUpper(val) && strings.Contains(val, "_") {
		return false
	}
	for _, re := range noPasswordRes[:2] {
		if re.MatchString(val) {
			return false
		}
	}
	return strings.ContainsFunc(val, unicode.IsLetter) && (strings.ContainsAny(val, "0123456789") || strongRe.MatchString(val))
}

func weakSecrets(text string) (out [][2]int) {
	for _, m := range matchLines(weakSecretRe, text, linesWith(text, "SECRET", "_KEY")) {
		if secretNameRe.MatchString(text[m[2]:m[3]]) {
			continue
		}
		for g := 4; g < len(m); g += 2 {
			if m[g] < 0 {
				continue
			}
			start, end := m[g], m[g+1]
			if g == 8 {
				end = withoutBracket(text, start, valueEnd(text, start, end))
				for end > start && (text[end-1] == '.' || strings.IndexByte("]}", text[end-1]) >= 0 && !strings.ContainsAny(text[start:end-1], "[{")) {
					end--
				}
			}
			if start < end && isWeakSecret(text[start:end]) && !isCodeName(text, start, end) {
				out = append(out, [2]int{start, end})
			}
		}
	}
	return out
}

// codeNumberedRe is a name in code: "encryptionKey1024".
var codeNumberedRe = regexp.MustCompile(`^[a-z]{2,}(?:[A-Z][a-z]{2,})+\d{0,4}$`)

// codeAlgorithmRe is an algorithm or a format with its number, as it stands
// in the name of a type: "Ed25519PrivateKey", "X509Certificate2".
var codeAlgorithmRe = regexp.MustCompile(`(?i)(?:ed|x|aes|rsa|dsa|sha|ecdsap?|ecdhp?|p|secp|sect|curve|chacha|salsa|poly|md|des|rc|argon|pbkdf|base|utf|pkcs|blake|sm|hs|rs|es|ps|oauth|bip|ntlmv|v|u?int|bytes)\d+(?:k1|r1|[bs]p?\d+)?`)

// typeNameRe is a name of words, one after the other, and maybe a digit.
var typeNameRe = regexp.MustCompile(`^(?:[A-Z]?[a-z]{2,}|[A-Z]{2,}| )*\d?$`)

// isTypeName reports whether val is the name of a type or a function with an
// algorithm's number in it. All the rest of it has to be words.
func isTypeName(val string) bool {
	val = strings.TrimLeft(val, "&*")
	if !codeAlgorithmRe.MatchString(val) {
		return false
	}
	rest := codeAlgorithmRe.ReplaceAllString(val, " ")
	if !typeNameRe.MatchString(rest) {
		return false
	}
	found := false
	for _, part := range namePartRe.FindAllString(rest, -1) {
		word := strings.ToLower(part)
		if !codeWords[word] && !commonWords()[word] && !techWords[word] {
			return false
		}
		found = found || codeWords[word]
	}
	return found
}

// isCodeName reports whether text[start:end] is a name in code: that of a
// type, or of a function that is called there.
func isCodeName(text string, start, end int) bool {
	return end < len(text) && text[end] == '(' && calledRe.MatchString(text[start:end]) || isTypeName(text[start:end])
}

// codeWords are words in the names of types that hold keys.
var codeWords = wordSet(`key keys secret secrets token tokens private public shared signing signature signer verifying verifier certificate cert cipher crypto encryption encrypted encrypt decrypt
	hash hmac digest url uri gcm rsa ec aes cbc ctr aead string bytes buffer parameters params provider generator factory encoder decoder encode decode pair keypair seed value type spec handle data`)

// calledRe is a name that is called: "generateAES256Key" before "(".
var calledRe = regexp.MustCompile(`^[&*]?[A-Za-z_][\w.]*$`)

// nextFieldRe is the next field of a query.
var nextFieldRe = regexp.MustCompile(`&[A-Za-z_][\w.-]*=`)

// appSecretWords are in every line appSecretRe and machineKeyRe match in, in
// small letters.
var appSecretWords = []string{"secret", "_key", "_token", "refreshtoken", "encryptionkey", "signingkey", "masterkey", "jwtkey", "validationkey", "decryptionkey"}

func appSecrets(text string) (out [][2]int) {
	if containsAny(text, "ecret", "ECRET", "_key", "_KEY", "Key", "_token", "_TOKEN", "Token") {
		lines := linesWith(lowerASCII(text), appSecretWords...)
		for _, m := range matchLines(appSecretRe, text, lines) {
			end := m[3]
			if loc := nextFieldRe.FindStringIndex(text[m[2]:end]); loc != nil {
				end = m[2] + loc[0] // "client_secret=x&grant_type=y"
			}
			for end > m[2] && text[end-1] == '.' {
				end-- // of the sentence
			}
			if isGenerated(text[m[2]:end]) && !isCodeName(text, m[2], end) {
				out = append(out, [2]int{m[2], end})
			}
		}
		out = append(out, weakSecrets(text)...)
		for _, m := range matchLines(machineKeyRe, text, lines) {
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
