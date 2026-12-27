package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Made-up characters for keys.
var (
	keyChars = strings.Repeat("aB3dE5gH7jK9mN1pQ", 12)
	keyHex   = strings.Repeat("3f9a7c1e5b8d2046", 8)
)

const keyDigits = "273619485026"

// keyKinds are keys of the kinds that have more than one prefix, and how the
// placeholder of each begins.
var keyKinds = []struct{ key, want string }{
	{"AKIAQ7XK2M9PZ4WBN3VT", "AKIAFAKE"},
	{"ASIAQ7XK2M9PZ4WBN3VT", "ASIAFAKE"},
	{"AROAQ7XK2M9PZ4WBN3VT", "AROAFAKE"},
	{"AIDAQ7XK2M9PZ4WBN3VT", "AIDAFAKE"},
	{"ghp_" + keyChars[:36], "ghp_FAKE"},
	{"gho_" + keyChars[:36], "gho_FAKE"},
	{"ghu_" + keyChars[:36], "ghu_FAKE"},
	{"ghs_" + keyChars[:36], "ghs_FAKE"},
	{"ghr_" + keyChars[:36], "ghr_FAKE"},
	{"github_pat_" + keyChars[:22] + "_" + keyChars[:59], "github_pat_FAKE"},
	{"xoxb-" + keyDigits + "-" + keyDigits + "-" + keyChars[:24], "xoxb-9999999999-9999999999-FAKE"},
	{"xoxp-" + keyDigits + "-" + keyDigits + "-" + keyHex[:32], "xoxp-9999999999-9999999999-FAKE"},
	{"xoxa-" + keyDigits + "-" + keyDigits + "-" + keyChars[:24], "xoxa-9999999999-9999999999-FAKE"},
	{"xoxr-" + keyDigits + "-" + keyDigits + "-" + keyChars[:24], "xoxr-9999999999-9999999999-FAKE"},
	{"sk_live_" + keyChars[:24], "sk_live_FAKE"},
	{"sk_test_" + keyChars[:24], "sk_test_FAKE"},
	{"rk_live_" + keyChars[:24], "rk_live_FAKE"},
	{"rk_test_" + keyChars[:24], "rk_test_FAKE"},
	{"dop_v1_" + keyHex[:64], "dop_v1_FAKE"},
	{"doo_v1_" + keyHex[:64], "doo_v1_FAKE"},
	{"dor_v1_" + keyHex[:64], "dor_v1_FAKE"},
	{"dckr_pat_" + keyChars[:27], "dckr_pat_FAKE"},
	{"dckr_oat_" + keyChars[:32], "dckr_oat_FAKE"},
	{"hvs." + keyChars[:95], "hvs.FAKE"},
	{"hvb." + keyChars[:140], "hvb.FAKE"},
	{"cfat_" + keyChars[:40] + keyHex[:8], "cfat_FAKE"},
	{"cfut_" + keyChars[:40] + keyHex[:8], "cfut_FAKE"},
	{"cfk_" + keyChars[:40] + keyHex[:8], "cfk_FAKE"},
	{"sk-" + keyChars[:20] + "T3BlbkFJ" + keyChars[:20], "sk-FAKE"},
	{"sk-proj-" + keyChars[:20] + "T3BlbkFJ" + keyChars[:20], "sk-proj-FAKE"},
	{"sk-svcacct-" + keyChars[:20] + "T3BlbkFJ" + keyChars[:20], "sk-svcacct-FAKE"},
	{"sk-ant-api03-" + keyChars[:93] + "AA", "sk-ant-api03-FAKE"},
	{"sk-ant-admin01-" + keyChars[:93] + "AA", "sk-ant-admin01-FAKE"},
}

// A key's placeholder begins as the key does, so that a test key does not
// look like a live one, or a temporary key like a permanent one.
func TestKeyKind_ShownByPrefix(t *testing.T) {
	for _, c := range keyKinds {
		e := New(openStoreWith(t), DefaultDetectors()...)
		for _, text := range []string{"k: " + c.key + " x", "see_" + "\n" + c.key + ", " + c.key, `{"k":"` + c.key + `"}`} {
			sent, err := e.Tokenize(text)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(sent, c.key) || !strings.Contains(sent, c.want) {
				t.Errorf("%q sent as %q, not %s", text, sent, c.want)
			}
			if back := e.Detokenize(sent); back != text {
				t.Errorf("%q came back as %q", text, back)
			}
			if again, err := e.Tokenize(sent); err != nil || again != sent {
				t.Errorf("%q sent again as %q (%v)", sent, again, err)
			}
			// Also where the store does not know the placeholder.
			if other, _ := New(openStoreWith(t), DefaultDetectors()...).Tokenize(sent); other != sent {
				t.Errorf("placeholder %q replaced by %q", sent, other)
			}
		}
	}
}

// A key that has a placeholder of an earlier version keeps it.
func TestKeyKind_OldPlaceholderStays(t *testing.T) {
	key, old := "sk_test_"+keyChars[:24], "sk_live_FAKE0123456789abcdef"
	e := New(openStoreWith(t, storedValue{key, old, tokenstore.EntityStripeKey}), DefaultDetectors()...)
	sent, err := e.Tokenize("key " + key)
	if err != nil || sent != "key "+old || e.Detokenize(sent) != "key "+key {
		t.Errorf("sent as %q (%v)", sent, err)
	}
}
