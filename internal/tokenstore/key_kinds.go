package tokenstore

import (
	"slices"
	"strings"
)

// keyPrefixes are the prefixes a kind of key can have: first the one of its
// usual placeholder, then the others, each of which says something else about
// the key (a test key, a temporary one). None begins with one before it but
// the first.
var keyPrefixes = map[EntityType][]string{
	EntityAWSKey:      {"AKIA", "ASIA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "APKA"},
	EntityGitHubToken: {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	EntitySlackToken:  {"xoxb-", "xoxp-", "xoxa-", "xoxr-"},
	EntityStripeKey:   {"sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_"},
	EntityRazorpay:    {"rzp_live_", "rzp_test_"},
	EntityCircleCI:    {"CCIPAT_", "CCIPRJ_"},
	EntityTwilioSID:   {"AC", "SK"},
	EntityGitLabToken: {"glpat-", "gldt-", "glrt-", "glrtr-", "glcbt-", "gljsrt-", "glptt-", "glft-", "glimt-", "glagent-", "gloas-",
		"glwt-", "glsoat-", "glffct-", "glhcat-"},
	EntityDigitalOcean: {"dop_v1_", "doo_v1_", "dor_v1_"},
	EntityDockerHub:    {"dckr_pat_", "dckr_oat_"},
	EntityVault:        {"hvs.", "hvb."},
	EntityCloudflare:   {"cfat_", "cfut_", "cfk_"},
	EntityOpenAI:       {"sk-", "sk-proj-", "sk-svcacct-", "sk-service-"},
	EntityAnthropicKey: {"sk-ant-api03-", "sk-ant-admin01-"},
}

// KeyType is et for the key real, so that its placeholder begins as real does:
// "sk_test_FAKE<hex>", not "sk_live_FAKE<hex>".
func KeyType(et EntityType, real string) EntityType {
	prefixes := keyPrefixes[et]
	for i := 1; i < len(prefixes); i++ {
		if len(real) > len(prefixes[i]) && strings.EqualFold(real[:len(prefixes[i])], prefixes[i]) {
			return et + labelSep + EntityType(prefixes[i])
		}
	}
	return et
}

// IsKeyPlaceholder reports whether s holds what a placeholder of the kind et
// begins with, under any of its prefixes.
func IsKeyPlaceholder(et EntityType, s, marker string) bool {
	if strings.Contains(s, marker) {
		return true
	}
	prefixes := keyPrefixes[et]
	for i := 1; i < len(prefixes); i++ {
		if strings.Contains(s, prefixes[i]+strings.TrimPrefix(marker, prefixes[0])) {
			return true
		}
	}
	return false
}

// keyShape is the placeholder of et with another of its prefixes.
func keyShape(et EntityType, prefix string) (shape func() string, ok bool) {
	prefixes := keyPrefixes[et]
	if len(prefixes) == 0 {
		return nil, false
	}
	return func() string { return prefix + strings.TrimPrefix(randomTokenShapes[et](), prefixes[0]) }, true
}

// SecretKinds are the kinds of secret that a placeholder names, "tok-session-"
// for one. LabelledType gives one to an EntityBearerToken or an
// EntityItsdangerousToken; without, they begin with "tok-bearer-" and
// "tok-signed-".
var SecretKinds = []string{"session", "csrf", "aws-session", "google-oauth", "huggingface", "shopify", "pypi", "databricks", "slack-app",
	"telegram", "discord", "entra", "azure-sas"}

func namesSecretKind(et EntityType) bool {
	return et == EntityBearerToken || et == EntityItsdangerousToken
}

// secretShape is the placeholder of a secret of that kind, which can also be
// another type, whose placeholder it then has.
func secretShape(kind string) func() string {
	as := EntityType(kind)
	if shape, _, ok := as.sized(); ok {
		return shape
	}
	if shape, ok := randomTokenShapes[as]; ok {
		return shape
	}
	return func() string { return "tok-" + kind + "-" + randomHex(16) }
}

// ShownAs is et, a type found by its label, with the placeholder of as: a
// GitHub token behind "Bearer" is still looked for everywhere, and looks like
// one.
func ShownAs(et, as EntityType) EntityType { return et + labelSep + as }

// IsSecretPlaceholder reports whether s begins as the placeholder of a secret
// of any kind does.
func IsSecretPlaceholder(s string) bool {
	rest, ok := strings.CutPrefix(s, "tok-")
	return ok && (strings.HasPrefix(s, TokenBearerPrefix) || strings.HasPrefix(s, TokenItsdangerousPrefix) ||
		slices.ContainsFunc(SecretKinds, func(kind string) bool { return strings.HasPrefix(rest, kind+"-") }))
}
