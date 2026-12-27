package tokenstore

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// Token namespaces are deliberately distinct from any real value shape, so
// a token can never be mistaken for (or collide with) a real one, and so
// the detokenize direction can find tokens with a single fixed-format
// regex instead of a lookup table scan. Exported so the redact package can
// build its detokenize detectors from the same constants.
const (
	// TokenDomainPrefix begins every generated domain (org-identifying)
	// token: "tok" + 16 hex chars, e.g. "tok1a2b3c4d5e6f70". Prefix-based
	// rather than the previous suffix-based ".tok.internal" specifically
	// so a REAL public suffix can follow the token in the visible text
	// (preserving country/sector context for Claude) while the token
	// itself stays unambiguously recognizable for the detokenize
	// direction; see redact.Engine's detokenizeDomainTokens.
	TokenDomainPrefix = "tok"
	// TokenEmailLocalPrefix begins every generated email-local-part
	// token: "user-" + 12 hex chars.
	TokenEmailLocalPrefix = "user-"
	// TokenIPNetworkPrefix begins every generated IPv4 /24-network token:
	// "198.18." + one octet (0-255), e.g. "198.18.42"; the last octet of
	// the visible address is the REAL host octet, preserved by the
	// caller, not part of this token. Base is 198.18.0.0/15 (RFC 2544,
	// reserved for network interconnect device benchmark testing) rather
	// than an RFC 1918 block like 10.0.0.0/8: internal pentest
	// engagements routinely target real 10.x/172.16-31.x/192.168.x
	// addresses, so this tool's own token space deliberately avoids
	// living in a range real targets are likely to use, to keep "is this
	// address real or ours" unambiguous.
	TokenIPNetworkPrefix = "198.18."
	// TokenIPNetworkPrefix2 is the second half of the same RFC 2544
	// block, used for networks 257-512 of an engagement.
	TokenIPNetworkPrefix2 = "198.19."
	// TokenIPNetworkOverflowPrefix begins the tokens minted once both
	// halves of 198.18.0.0/15 are used up: "240." + two octets, e.g.
	// "240.3.17". 240.0.0.0/4 is the reserved "class E" block, never
	// routed and not used for real hosts, so like 198.18.0.0/15 it
	// cannot be mistaken for a target. It is the fallback rather than
	// the default because tools and readers recognise it less readily
	// as an ordinary address.
	TokenIPNetworkOverflowPrefix = "240."
	// TokenIPv6NetworkPrefix begins every generated IPv6 /64-network
	// token: "fd00:c0de:" + two hex groups (32 bits), e.g.
	// "fd00:c0de:1a2b:3c4d"; the last four groups (64-bit interface ID)
	// of the visible address are preserved from the real one. fd00::/8
	// is RFC 4193 Unique Local Address space, reserved for private use,
	// never a real global address.
	TokenIPv6NetworkPrefix = "fd00:c0de:"
	// TokenPhonePrefix is the NANP N11/reserved 555-01XX exchange, which
	// carriers never assign to real subscribers. Every generated NANP
	// phone token embeds this as a fragment ("<area code>-" + this +
	// two digits, e.g. "415-555-0142"), not as the token's own literal
	// start; see fakeAreaCode's doc comment for why.
	TokenPhonePrefix = "555-01"
	// TokenIntlPhonePrefix begins every generated international-phone
	// subscriber token: "555-" + 4 digits. The real country calling code
	// is NOT part of this token; it's a real, preserved value appended
	// by the caller (see redact.intlPhoneDetector), the same way a real
	// domain suffix is appended outside the domain org-token.
	TokenIntlPhonePrefix = "555-"
	// TokenJWTPrefix begins every generated JWT token's first ("header")
	// segment, not valid base64url of real JSON, just a fixed marker
	// that can never appear in a real JWT (which always starts "eyJ" but
	// is never followed by the literal word "redacted").
	TokenJWTPrefix = "eyJredacted"
	// TokenBearerPrefix begins every generated opaque bearer/API token.
	TokenBearerPrefix = "tok-bearer-"
	// TokenAWSKeyPrefix begins every generated fake AWS access key ID. It
	// keeps the real "AKIA" prefix (so it's still recognizable as an AWS
	// key shape) but is never a real, issuable key since AWS never
	// allocates "FAKE" as the next 4 characters.
	TokenAWSKeyPrefix = "AKIAFAKE"
	// TokenAWSSecretKeyPrefix begins every generated fake AWS secret
	// access key. Unlike the key ID, AWS secret keys have no documented
	// never-allocated prefix to anchor a "structurally guaranteed
	// non-issuable" fake on (they're free-form random base64, not a
	// fixed-prefix identifier scheme), so this follows
	// TokenBearerPrefix's approach instead: a plainly human-readable
	// "this is a placeholder" marker rather than an attempt at visual
	// realism.
	TokenAWSSecretKeyPrefix = "tok-aws-secret-"
	// TokenPEMKeyBeginMarker/TokenPEMKeyEndMarker wrap every generated
	// fake PEM private-key block body.
	TokenPEMKeyBeginMarker = "-----BEGIN REDACTED PRIVATE KEY-----\n"
	TokenPEMKeyEndMarker   = "\n-----END REDACTED PRIVATE KEY-----"
	// TokenMACPrefix begins every generated fake MAC address: "02" as
	// the first octet sets IEEE 802's locally-administered bit, which by
	// definition can never be a real, globally-assigned vendor OUI.
	TokenMACPrefix = "02:00:00:"
	// TokenAadhaarPrefix begins every generated fake Aadhaar token: "0000"
	// + 8 more digits. Real Aadhaar numbers are structurally guaranteed
	// (by UIDAI's own numbering rule) to never begin with 0 or 1, so this
	// can never collide with or be mistaken for a real one, while still
	// keeping the familiar 12-digit shape.
	TokenAadhaarPrefix = "0000 "
	// TokenPANPrefix begins every generated fake PAN: "FAKEP" + 4 digits
	// + 1 letter. Position 4 of a real PAN (the "E" here) is a
	// holder-type code from a fixed set (P/C/H/A/B/G/J/L/F/T), and "E" isn't
	// in it, so this is structurally guaranteed non-issuable, not just
	// visually distinct.
	TokenPANPrefix = "FAKEP"
	// TokenCardPrefix begins every fake card number. No card starts with 0.
	TokenCardPrefix = "0000-"
	// TokenSSNPrefix begins every fake SSN: area 000 is never issued.
	TokenSSNPrefix = "000-"
	// The two parts of a Windows login.
	TokenWinDomainPrefix = "addomain-"
	TokenWinUserPrefix   = "account-"
	// TokenIPv6HostPrefix is the first group of a fake last half of an IPv6
	// address.
	TokenIPv6HostPrefix = "c0de:"
	// TokenIBANCheck are the check digits of a fake IBAN. Real ones are 02
	// to 98.
	TokenIBANCheck = "00"
	// TokenPasswordHashPrefix begins every generated fake password-hash
	// token. "K", "H", and "S" aren't valid hex digits, so this can never
	// appear as a prefix of (or be confused with) a real hex-only hash;
	// same "FAKE"-as-a-non-hex-anchor idea as TokenAWSKeyPrefix.
	TokenPasswordHashPrefix = "FAKEHASH"

	// The prefixes below all begin fully-opaque vendor-credential tokens
	// (see the EntityGitHubToken family's doc comment in store.go). Each
	// embeds the real vendor prefix (so the credential TYPE stays
	// recognizable, genuinely useful context, not sensitive on its own)
	// followed by a "FAKE" marker before the random suffix, the same
	// "AKIAFAKE" idea used for AWS keys: 'K' isn't a valid hex digit, so
	// "FAKE" can never appear inside a real random-hex secret, making it
	// a safe, unambiguous anchor for the detokenize direction.
	TokenGitHubPrefix       = "ghp_FAKE"
	TokenGitLabPrefix       = "glpat-FAKE"
	TokenSlackTokenPrefix   = "xoxb-9999999999-9999999999-FAKE"
	TokenSlackWebhookMarker = "REDACTED-WEBHOOK-"
	TokenStripePrefix       = "sk_live_FAKE"
	TokenGoogleAPIKeyPrefix = "AIzaSyFAKE"
	TokenNPMPrefix          = "npm_FAKE"
	TokenTwilioSIDPrefix    = "ACFAKE"
	TokenSendGridPrefix     = "SG.FAKE"
	// TokenConnStringMarker begins the opaque replacement for BOTH
	// connection-string credential shapes this tool detects: a URL-style
	// "user:pass@host" span (the real scheme stays visible outside the
	// token, e.g. "mongodb://") and an ADO.NET/ODBC-style bare password
	// value (see redact.connStringDetector for both).
	TokenConnStringMarker = "REDACTED-CREDS-"

	TokenDigitalOceanPrefix    = "dop_v1_FAKE"
	TokenCloudflarePrefix      = "cfat_FAKE"
	TokenAzureStorageKeyPrefix = "REDACTED-AZUREKEY-"
	TokenArtifactoryPrefix     = "AKCpFAKE"
	TokenDockerHubPrefix       = "dckr_pat_FAKE"
	TokenCircleCIPrefix        = "CCIPAT_FAKE"
	TokenTerraformPrefix       = "FAKE00000000.atlasv1.FAKE"
	TokenSnykPrefix            = "deadfake-dead-fake-snyk-"
	TokenBitbucketPrefix       = "ATBBFAKE"
	TokenVaultPrefix           = "hvs.FAKE"
	TokenOpenAIPrefix          = "sk-FAKE"
	TokenOpenAIMarker          = "T3BlbkFJ"
	TokenAnthropicPrefix       = "sk-ant-api03-FAKE"
	TokenRazorpayPrefix        = "rzp_live_FAKE"
	TokenItsdangerousPrefix    = "tok-signed-"
	TokenCustomBlockPrefix     = "tok-blocked-"
	// TokenADMachineAccountPrefix begins every generated fake AD
	// machine-account name. The minted token itself always ends in a
	// literal "$" (baked in by the generator, not reconstructed via a
	// Format function), the same "preserve the structural marker,
	// opaque-ify the rest" idea as an AWS key token preserving its real
	// vendor prefix, and it keeps this a fully self-contained,
	// fixed-shape token (detokenize needs no custom per-entity logic,
	// just a plain tokenPatterns regex, unlike the domain/email/IP
	// cases that genuinely do have variable-length real structure to
	// carry through).
	TokenADMachineAccountPrefix = "FAKEHOST"
	// TokenGPPCPasswordPrefix begins every generated fake GPP cpassword
	// value, deliberately NOT valid base64 (contains "-", which never
	// appears in base64's alphabet), so it can never be mistaken for a
	// real decryptable cpassword value if it somehow ended up somewhere
	// this tool doesn't control.
	TokenGPPCPasswordPrefix = "FAKE-CPASSWORD-"
	// TokenPasswordPrefix begins every generated fake plaintext password.
	// Same "FAKE-" anchor as the cpassword token, so it reads as a
	// placeholder at a glance and can't collide with a random secret.
	TokenPasswordPrefix = "FAKE-PASSWORD-"
)

var counterKeyIPNetwork = []byte("ip_network")
var counterKeyIPv6Network = []byte("ipv6_network")

// fakeAreaCode returns an area code for a fake US number. Its exchange,
// 555-01XX (TokenPhonePrefix), is reserved for fictional use under every
// area code, so the number can never be a real one, whatever the code.
// Service codes (211, 911), toll-free and premium-rate codes are left out:
// they would look odd. That leaves 784 codes of 100 numbers each.
func fakeAreaCode() string {
	for {
		code := fmt.Sprint(200 + randomIndex(800))
		switch {
		case code[1:] == "11", code == "800", code == "833", code == "844", code == "855", code == "866", code == "877", code == "888", code == "900":
			continue
		}
		return code
	}
}

// randomTokenShapes is the mint recipe for every entity type whose token
// is drawn at random: one closure per type, each producing a fresh
// candidate on every call (see nextRandom for the retry loop around it).
// A table rather than a switch arm each, since the arms differed only in
// which prefix and how many random characters: with the recipes lined up
// here, "does this shape match what Detokenize's pattern for the same
// entity expects?" is one glance down the column rather than a scroll
// through near-identical cases. The two counter-based types (IPv4 and
// IPv6 networks) are NOT here; they need the write transaction to
// increment a persisted counter, which a bare func() string can't carry
// (see next's own switch).
var randomTokenShapes = map[EntityType]func() string{
	EntityDomain:     func() string { return TokenDomainPrefix + randomHex(8) },
	EntityEmailLocal: func() string { return TokenEmailLocalPrefix + randomHex(6) },
	EntityPhone: func() string {
		return fakeAreaCode() + "-" + TokenPhonePrefix + randomDigits(2)
	},
	EntityIntlPhone: func() string {
		// Retries within "01XX" -- TokenPhonePrefix's reserved NANP
		// subrange, a strict subset of this 0000-9999 draw -- so the
		// two token subspaces stay disjoint by construction. See
		// detokenizeIntlPhoneTokens's matching guard in engine.go for
		// what a collision would otherwise cause.
		d := randomDigits(4)
		for d >= "0100" && d <= "0199" {
			d = randomDigits(4)
		}
		return TokenIntlPhonePrefix + d
	},
	EntityJWT: func() string {
		return fmt.Sprintf("%s%s.%s.%s", TokenJWTPrefix, randomHex(4), randomHex(16), randomHex(16))
	},
	EntityBearerToken:  func() string { return TokenBearerPrefix + randomHex(16) },
	EntityAWSKey:       func() string { return TokenAWSKeyPrefix + strings.ToUpper(randomHex(6)) },
	EntityAWSSecretKey: func() string { return TokenAWSSecretKeyPrefix + randomHex(16) },
	EntityPEMKey:       func() string { return TokenPEMKeyBeginMarker + randomHex(24) + TokenPEMKeyEndMarker },
	EntityPasswordHash: func() string { return TokenPasswordHashPrefix + randomHex(24) },
	EntityMAC: func() string {
		// With at least one letter, so that the placeholder can show the
		// letter case the address was written in.
		h := randomHex(3)
		for !strings.ContainsAny(h, "abcdef") {
			h = randomHex(3)
		}
		return TokenMACPrefix + h[0:2] + ":" + h[2:4] + ":" + h[4:6]
	},
	EntityAadhaar:   func() string { return TokenAadhaarPrefix + randomDigits(4) + " " + randomDigits(4) },
	EntityCard:      func() string { return TokenCardPrefix + randomDigits(12) },
	EntityIBAN:      func() string { return "GB" + TokenIBANCheck + randomDigits(18) },
	EntityWinDomain: func() string { return TokenWinDomainPrefix + randomHex(6) },
	EntityWinUser:   func() string { return TokenWinUserPrefix + randomHex(6) },

	EntityWinDomainForm: func() string { return TokenWinDomainPrefix + randomHex(6) },
	EntityWinUserForm:   func() string { return TokenWinUserPrefix + randomHex(6) },
	EntityIPv6Host: func() string {
		// No group is zero, so that it is written in one way only.
		group := func() string { return "a" + randomHex(2)[:3] }
		return TokenIPv6HostPrefix + group() + ":" + group() + ":" + group()
	},
	EntitySSN:             func() string { return TokenSSNPrefix + randomDigits(2) + "-" + randomDigits(4) },
	EntityPAN:             func() string { return TokenPANPrefix + randomDigits(4) + randomUpperLetter() },
	EntityGitHubToken:     func() string { return TokenGitHubPrefix + randomHex(16) },
	EntityGitLabToken:     func() string { return TokenGitLabPrefix + randomHex(8) },
	EntitySlackToken:      func() string { return TokenSlackTokenPrefix + randomHex(4) },
	EntitySlackWebhook:    func() string { return TokenSlackWebhookMarker + randomHex(16) },
	EntityStripeKey:       func() string { return TokenStripePrefix + randomHex(8) },
	EntityGoogleAPIKey:    func() string { return TokenGoogleAPIKeyPrefix + randomHex(14) },
	EntityNPMToken:        func() string { return TokenNPMPrefix + randomHex(16) },
	EntityConnString:      func() string { return TokenConnStringMarker + randomHex(12) },
	EntityTwilioSID:       func() string { return TokenTwilioSIDPrefix + randomHex(15) },
	EntitySendGridKey:     func() string { return fmt.Sprintf("%s%s.%s", TokenSendGridPrefix, randomHex(10), randomHex(20)) },
	EntityDigitalOcean:    func() string { return TokenDigitalOceanPrefix + randomHex(30) },
	EntityCloudflare:      func() string { return TokenCloudflarePrefix + randomHex(22) },
	EntityAzureStorageKey: func() string { return TokenAzureStorageKeyPrefix + randomHex(30) },
	EntityArtifactory:     func() string { return TokenArtifactoryPrefix + randomHex(30) },
	EntityDockerHub:       func() string { return TokenDockerHubPrefix + randomHex(14) },
	EntityCircleCI:        func() string { return fmt.Sprintf("%s%s_%s", TokenCircleCIPrefix, randomHex(9), randomHex(20)) },
	EntityTerraform:       func() string { return TokenTerraformPrefix + randomHex(30) },
	EntitySnyk:            func() string { return TokenSnykPrefix + randomHex(6) },
	EntityBitbucket:       func() string { return TokenBitbucketPrefix + randomHex(20) },
	EntityVault:           func() string { return TokenVaultPrefix + randomHex(50) },
	EntityOpenAI: func() string {
		return fmt.Sprintf("%s%s%s%s", TokenOpenAIPrefix, randomHex(10), TokenOpenAIMarker, randomHex(10))
	},
	EntityAnthropicKey:      func() string { return TokenAnthropicPrefix + randomHex(44) + "AA" },
	EntityRazorpay:          func() string { return TokenRazorpayPrefix + randomHex(5) },
	EntityItsdangerousToken: func() string { return TokenItsdangerousPrefix + randomHex(16) },
	EntityCustomBlock:       func() string { return TokenCustomBlockPrefix + randomHex(6) },
	EntityTenant:            func() string { return TokenCustomBlockPrefix + randomHex(6) },
	EntityADMachineAccount:  func() string { return TokenADMachineAccountPrefix + randomHex(6) + "$" },
	EntityGPPCPassword:      func() string { return TokenGPPCPasswordPrefix + randomHex(24) },
	EntityPassword:          func() string { return TokenPasswordPrefix + randomHex(12) },
}

// intlPhoneTypePrefix begins the types IntlPhoneType returns.
const intlPhoneTypePrefix = string(EntityIntlPhone) + "/"

// IntlPhoneType is EntityIntlPhone for a number whose national part has n
// digits: its placeholder has as many, "555" first, so that it can be
// written the way the number is. Under seven digits there would be too few
// placeholders, and it is EntityIntlPhone itself.
func IntlPhoneType(n int) EntityType {
	if n < 7 {
		return EntityIntlPhone
	}
	return EntityType(intlPhoneTypePrefix + strconv.Itoa(n))
}

func (et EntityType) intlPhoneDigits() (int, bool) {
	digits, ok := strings.CutPrefix(string(et), intlPhoneTypePrefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	return n, err == nil && n >= 7
}

// CardType is EntityCard for a number of n digits.
func CardType(n int) EntityType { return EntityType(string(EntityCard) + "/" + strconv.Itoa(n)) }

// IBANType is EntityIBAN for one of n characters in country.
func IBANType(country string, n int) EntityType {
	return EntityType(string(EntityIBAN) + "/" + country + strconv.Itoa(n))
}

// LabelledType is et, EntityCustomBlock, EntityTenant or one with a kind of
// SecretKinds, for a value whose
// placeholder says what it is: "tok-blocked-name-<hex>" for the label name.
// Without one the placeholder has none.
func LabelledType(et EntityType, label string) EntityType { return et + labelSep + EntityType(label) }

const labelSep = "~"

// sized returns the token shape of a CardType, an IBANType, a LabelledType or
// a KeyType.
func (et EntityType) sized() (shape func() string, base EntityType, ok bool) {
	if base, label, found := strings.Cut(string(et), labelSep); found {
		if shape, ok := keyShape(EntityType(base), label); ok {
			return shape, EntityType(base), true
		}
		if namesSecretKind(EntityType(base)) && label != "" {
			return secretShape(label), EntityType(base), true
		}
		if label != "" {
			label += "-"
		}
		return func() string { return TokenCustomBlockPrefix + label + randomHex(6) }, EntityType(base), true
	}
	if s, found := strings.CutPrefix(string(et), string(EntityCard)+"/"); found {
		if n, err := strconv.Atoi(s); err == nil && n > 8 {
			return func() string { return TokenCardPrefix + randomDigits(n-4) }, EntityCard, true
		}
	}
	if s, found := strings.CutPrefix(string(et), string(EntityIBAN)+"/"); found && len(s) > 2 {
		if n, err := strconv.Atoi(s[2:]); err == nil && n > 10 {
			return func() string { return s[:2] + TokenIBANCheck + randomDigits(n-4) }, EntityIBAN, true
		}
	}
	return nil, "", false
}

// Base is et as it is stored and shown.
func (et EntityType) Base() EntityType {
	if _, base, ok := et.sized(); ok {
		return base
	}
	if _, ok := et.intlPhoneDigits(); ok {
		return EntityIntlPhone
	}
	return et
}

// AllEntityTypes returns every entity type this package can mint a token
// for, sorted so callers get a stable order.
//
// Derived from the generator's own tables (randomTokenShapes, plus the
// two counter-based network types nextToken switches on separately)
// rather than a hand-maintained list: a list would silently stop
// covering the day someone adds an entity type and doesn't know to also
// edit it, which is the failure mode where a missing check looks exactly
// like a passing one. Exported for the cross-package invariants that
// have to hold for EVERY type at once, not just the ones a given test
// happened to name: that each minted token still round-trips through
// redact.Engine.Detokenize, and that none of them outgrows the
// streaming flush window (see proxyserver's maxHeldTokenRunBytes).
func AllEntityTypes() []EntityType {
	out := make([]EntityType, 0, len(randomTokenShapes)+2)
	out = append(out, EntityIPNetwork, EntityIPv6Network)
	for et := range randomTokenShapes {
		out = append(out, et)
		for _, prefix := range keyPrefixes[et] {
			if kind := KeyType(et, prefix+"x"); kind != et {
				out = append(out, kind)
			}
		}
	}
	for _, kind := range SecretKinds {
		out = append(out, LabelledType(EntityBearerToken, kind))
	}
	slices.Sort(out)
	return out
}

// nextToken mints a new token for entity type et. It must be called
// inside an open bbolt write transaction (tx) so counter increments and
// collision checks are atomic with the caller's own persistence of the
// mapping. existingTokens lets it avoid (vanishingly unlikely)
// collisions with already-minted random tokens without a DB round trip.
func nextToken(tx *bolt.Tx, et EntityType, existingTokens map[string]string, ipNetworkLimit uint32) (string, error) {
	// The two counter-based network types come first: unlike everything
	// in randomTokenShapes, their token IS a sequence position, so
	// they're allocated from a persisted counter rather than drawn.
	switch et {
	case EntityIPNetwork:
		return nextIPNetwork(tx, existingTokens, ipNetworkLimit)
	case EntityIPv6Network:
		return nextIPv6Network(tx, existingTokens)
	}
	if n, ok := et.intlPhoneDigits(); ok {
		return nextRandom(existingTokens, func() string { return "555" + randomDigits(n-3) })
	}
	if shape, _, ok := et.sized(); ok {
		return nextRandom(existingTokens, shape)
	}
	shape, ok := randomTokenShapes[et]
	if !ok {
		return "", fmt.Errorf("unknown entity type %q", et)
	}
	return nextRandom(existingTokens, shape)
}

// nextRandom draws until it has a token that is not in use. Most shapes
// have so many that one draw does it; the many draws are for phone numbers,
// which are few enough to fill up.
func nextRandom(existingTokens map[string]string, gen func() string) (string, error) {
	for range 1000 {
		candidate := gen()
		if _, taken := existingTokens[candidate]; !taken {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("failed to generate a unique token")
}

// How many distinct IPv4 /24 networks one engagement can hold.
//
// DefaultIPNetworks is the whole of 198.18.0.0/15: 256 under 198.18.
// and 256 under 198.19. Past that a store fails closed unless its
// extended pool is switched on (Store.SetExtendedIPv4Pool, the proxy's
// --extended-ipv4-pool flag), which adds 65,536 under 240.x.y. The
// class E range is opt-in because it is a less ordinary-looking
// address than the benchmark block, and an operator should choose to
// see it rather than have it appear once a scan grows large enough.
const (
	DefaultIPNetworks  uint32 = 512
	ExtendedIPNetworks uint32 = DefaultIPNetworks + 65536
)

// ipNetworkToken is the token for the n-th (0-indexed) network minted in
// an engagement. The order is fixed, so tokens minted before the pool
// was extended past 198.18. keep their meaning.
func ipNetworkToken(n uint32) string {
	switch {
	case n < 256:
		return fmt.Sprintf("%s%d", TokenIPNetworkPrefix, n)
	case n < 512:
		return fmt.Sprintf("%s%d", TokenIPNetworkPrefix2, n-256)
	default:
		n -= 512
		return fmt.Sprintf("%s%d.%d", TokenIPNetworkOverflowPrefix, n/256, n%256)
	}
}

// IsIPv4PlaceholderAddr reports whether addr lies in a range this
// package mints IPv4 tokens from: 198.18.0.0/15 or 240.0.0.0/8. The
// detector must leave such an address alone, since it is (or is
// indistinguishable from) one of this tool's own placeholders. That
// holds for 240.0.0.0/8 whether or not the extended pool is on for this
// run: a token minted there by an earlier run must still be recognised.
func IsIPv4PlaceholderAddr(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	return (b[0] == 198 && (b[1] == 18 || b[1] == 19)) || b[0] == 240
}

// ErrIPv4Exhausted is returned when every IPv4 network placeholder is in
// use; the proxy tells the client, since only a restart with a larger
// pool lets the engagement continue.
var ErrIPv4Exhausted = errors.New("exhausted the IPv4 network token space")

// nextIPNetwork mints a fake /24-network token; see ipNetworkToken for
// the ranges, used in order, and limit for how far into them this store
// may go. Real value key (chosen by the caller, redact.ipv4Detector) is
// the real address's first three octets, so every host in the same real
// /24 shares this same token. Slots are never reused: the counter only
// grows, so removing a mapping does not free its token.
//
// A refused mint returns an error from inside the caller's transaction,
// which rolls the counter increment back, so the next network gets the
// very next slot once the limit is raised.
func nextIPNetwork(tx *bolt.Tx, existingTokens map[string]string, limit uint32) (string, error) {
	b := tx.Bucket(bucketCounters)
	n, err := incrementCounter(b, counterKeyIPNetwork)
	if err != nil {
		return "", err
	}
	if n > limit {
		if limit < ExtendedIPNetworks {
			return "", fmt.Errorf("%w (%d networks in 198.18.0.0/15); restart the proxy with --extended-ipv4-pool to continue in 240.0.0.0/8", ErrIPv4Exhausted, limit)
		}
		return "", fmt.Errorf("%w (%d networks)", ErrIPv4Exhausted, limit)
	}
	candidate := ipNetworkToken(n - 1) // n is 1-indexed
	if _, taken := existingTokens[candidate]; taken {
		return "", fmt.Errorf("token IP network collision on %s (counter desync)", candidate)
	}
	return candidate, nil
}

// nextIPv6Network mints a fake /64-network token: "fd00:c0de:" + two hex
// groups (32 bits from a counter; over four billion distinct networks,
// no realistic exhaustion risk).
func nextIPv6Network(tx *bolt.Tx, existingTokens map[string]string) (string, error) {
	b := tx.Bucket(bucketCounters)
	n, err := incrementCounter(b, counterKeyIPv6Network)
	if err != nil {
		return "", err
	}
	high := uint16(n >> 16)
	low := uint16(n)
	candidate := fmt.Sprintf("%s%04x:%04x", TokenIPv6NetworkPrefix, high, low)
	if _, taken := existingTokens[candidate]; taken {
		return "", fmt.Errorf("token IPv6 network collision on %s (counter desync)", candidate)
	}
	return candidate, nil
}

// incrementCounter atomically reads-increments-writes a uint32 counter in
// bucket b under key, returning the new value. Must be called inside the
// same write transaction that persists whatever the counter is gating.
func incrementCounter(b *bolt.Bucket, key []byte) (uint32, error) {
	var cur uint32
	if raw := b.Get(key); raw != nil {
		if len(raw) != 4 {
			return 0, fmt.Errorf("corrupt counter value for %s", key)
		}
		cur = binary.BigEndian.Uint32(raw)
	}
	cur++
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, cur)
	if err := b.Put(key, buf); err != nil {
		return 0, err
	}
	return cur, nil
}

// randomDigits returns a string of n random decimal digits (0-9 each),
// using crypto/rand, for token bodies that must look numeric (Aadhaar,
// PAN, international phone subscriber numbers), where hex output would
// include non-digit characters.
func randomDigits(n int) string {
	digits := make([]byte, n)
	for i := range digits {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			panic(fmt.Sprintf("tokenstore: crypto/rand read failed: %v", err))
		}
		digits[i] = byte('0') + byte(d.Int64())
	}
	return string(digits)
}

// randomUpperLetter returns one random uppercase A-Z letter.
func randomUpperLetter() string {
	n, err := rand.Int(rand.Reader, big.NewInt(26))
	if err != nil {
		panic(fmt.Sprintf("tokenstore: crypto/rand read failed: %v", err))
	}
	return string(rune('A' + n.Int64()))
}

// randomIndex returns a cryptographically random index in [0, n).
func randomIndex(n int) int {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(fmt.Sprintf("tokenstore: crypto/rand read failed: %v", err))
	}
	return int(i.Int64())
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing is a fatal environment problem, not a
		// recoverable case; panic rather than mint a predictable token.
		panic(fmt.Sprintf("tokenstore: crypto/rand read failed: %v", err))
	}
	return hex.EncodeToString(buf)
}
