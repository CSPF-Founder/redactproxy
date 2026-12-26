package redact

import (
	"regexp"
	"strings"
)

// This file finds the password after "--password" or "--pass" and a space,
// for any command. (With a "=" it is a label like any other.) People write
// about the option as well, and help texts and code name it, so a word of
// letters alone counts only in quotes or before the next option.

var (
	passwordOptionRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(])--pass(?:word)?(?:[ \t]*\\\r?\n[ \t]*|[ \t]+)(?:'([^'\n]{1,200})'|"([^"\n]{1,200})"|([^\s'"` + "`" + `;&|<>]{1,200}))`)
	// passwordItemRe is the option and its value in a list of code.
	passwordItemRe = regexp.MustCompile(`["']--pass(?:word)?["'],[ \t]*(?:'([^'\n]{4,200})'|"([^"\n]{4,200})")`)
	// nextOptionRe is an option behind a value.
	nextOptionRe = regexp.MustCompile(`^[ \t]+--?[a-zA-Z]`)
)

// optionWords stand after "--password" in what people write about it.
var optionWords = wordSet(`option options flag flags parameter parameters argument arguments arg args switch value values string text prompt file stdin and or is are was in on to from for with without if the a an needs takes requires instead`)

func passwordOptions(text string) (out [][2]int) {
	if !strings.Contains(text, "--pass") {
		return nil
	}
	add := func(re *regexp.Regexp, accept func(val string, start, end int, quoted bool) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			for g := 2; g < len(m); g += 2 {
				if m[g] < 0 {
					continue
				}
				start, end, quoted := m[g], m[g+1], g < 6
				if !quoted {
					end = withoutBracket(text, start, valueEnd(text, start, end))
					for end > start+1 && strings.IndexByte(",", text[end-1]) >= 0 {
						end--
					}
				}
				if start < end && accept(text[start:end], start, end, quoted) {
					out = append(out, [2]int{start, end})
				}
				break
			}
		}
	}
	add(passwordOptionRe, func(val string, _, end int, quoted bool) bool {
		if !isOptionValue(val) || strings.HasPrefix(val, "@") || isTemplateVar.MatchString(val) {
			return false
		}
		if quoted {
			return true
		}
		if fileEndRe.MatchString(val) || wordListRe.MatchString(val) || termRe.MatchString(val) || strings.ContainsAny(val, "()[]{}") || strings.ContainsAny(val[:1], `\%`) || isMemberName(val) || capsNameRe.MatchString(val) {
			return false
		}
		if strings.ContainsAny(val, "0123456789") || strongRe.MatchString(val) {
			return true
		}
		return !optionWords[strings.ToLower(val)] && strings.ToUpper(val) != val && nextOptionRe.MatchString(text[end:])
	})
	add(passwordItemRe, func(val string, _, _ int, _ bool) bool { return isLikelyQuoted(val) })
	return out
}

// capsNameRe is what stands for a value in a help text: "PASSWORD2".
var capsNameRe = regexp.MustCompile(`^[A-Z][A-Z_]*(?:PASS|PASSWORD|PWD|PW|SECRET|VALUE)_?\d*$|^(?:PASS|PASSWORD|PWD|PW|SECRET|VALUE)_?\d*$`)

// memberRe is a member of an object in code, and memberNameRe one that holds
// a password by its name.
var (
	memberRe     = regexp.MustCompile(`^\$?([A-Za-z_]\w*)(?:(?:\.|->|::)[A-Za-z_]\w*)*(?:\.|->|::)([A-Za-z_]\w*)$`)
	memberNameRe = regexp.MustCompile(`(?i)pass|pwd|pw\d*$|secret|cred|token|key`)
	memberOwners = wordSet(`self this args arg opts opt options option config cfg conf settings setting env environ process params param req request ctx context user account auth creds credentials data form props state input body payload cls app obj model record row`)
)

// isMemberName reports whether val is a member of an object in code, with
// digits in its name: "self.passwordV2". "Harbor.Lamp7" is a password.
func isMemberName(val string) bool {
	m := memberRe.FindStringSubmatch(val)
	return m != nil && (strings.HasPrefix(val, "$") || memberOwners[strings.ToLower(m[1])] || memberNameRe.MatchString(m[2]))
}
