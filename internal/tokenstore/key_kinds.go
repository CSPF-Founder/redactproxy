package tokenstore

import "strings"

// keyPrefixes are the prefixes a kind of key can have: first the one of its
// usual placeholder, then the others, each of which says something else about
// the key (a test key, a temporary one). None begins with one before it but
// the first.
var keyPrefixes = map[EntityType][]string{
	EntityAWSKey:       {"AKIA", "ASIA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "APKA"},
	EntityGitHubToken:  {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	EntitySlackToken:   {"xoxb-", "xoxp-", "xoxa-", "xoxr-"},
	EntityStripeKey:    {"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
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
