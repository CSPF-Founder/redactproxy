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
	{"whsec_" + keyChars[:32], "whsec_FAKE"},
	{"rzp_live_" + keyChars[:14], "rzp_live_FAKE"},
	{"rzp_test_" + keyChars[:14], "rzp_test_FAKE"},
	{"CCIPAT_" + keyChars[:22] + "_" + keyHex[:40], "CCIPAT_FAKE"},
	{"CCIPRJ_" + keyChars[:22] + "_" + keyHex[:40], "CCIPRJ_FAKE"},
	{"AC" + keyHex[:32], "ACFAKE"},
	{"SK" + keyHex[:32], "SKFAKE"},
	{"glpat-" + keyChars[:20], "glpat-FAKE"},
	{"glpat-" + keyChars[:44] + ".01.0w1q7x2ab", "glpat-FAKE"},
	{"glpat-" + keyChars[:44] + ".0w1q7x2ab", "glpat-FAKE"},
	{"gldt-" + keyChars[:20], "gldt-FAKE"},
	{"glrt-" + keyChars[:20], "glrt-FAKE"},
	{"glrt-t1_" + keyChars[:44] + ".01.0w1q7x2ab", "glrt-FAKE"},
	{"glrtr-" + keyChars[:20], "glrtr-FAKE"},
	{"glcbt-64_" + keyChars[:20], "glcbt-FAKE"},
	{"glptt-" + keyHex[:40], "glptt-FAKE"},
	{"glft-" + keyChars[:20], "glft-FAKE"},
	{"glimt-" + keyChars[:25], "glimt-FAKE"},
	{"glagent-" + keyChars[:50], "glagent-FAKE"},
	{"gloas-" + keyChars[:64], "gloas-FAKE"},
	{"glsoat-" + keyChars[:20], "glsoat-FAKE"},
	{"glffct-" + keyChars[:20], "glffct-FAKE"},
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

// secretKinds are secrets with a placeholder of the shape "tok-<kind>-<hex>".
var secretKinds = []struct{ text, secret, want string }{
	{"k: %s x", "GOCSPX-" + keyChars[:28], "tok-google-oauth-"},
	{"k: %s x", "ya29." + keyChars[:60], "tok-google-oauth-"},
	{"k: %s x", "hf_" + strings.Repeat("aBcDeFgH", 5)[:34], "tok-huggingface-"},
	{"k: %s x", "shpat_" + keyHex[:32], "tok-shopify-"},
	{"k: %s x", "pypi-AgEIcHlwaS5vcmc" + keyChars[:70], "tok-pypi-"},
	{"k: %s x", "dapi" + keyHex[:32], "tok-databricks-"},
	{"k: %s x", "xapp-1-A0Q7XK2M9PZ-" + keyDigits + "-" + keyHex[:64], "tok-slack-app-"},
	{"k: %s x", "273619485:AA" + keyChars[:33], "tok-telegram-"},
	{"k: %s x", "aB3" + "8Q~" + keyChars[:34], "tok-entra-"},
	{"https://acmebank.blob.core.windows.net/a?sv=1&sig=%s", keyChars[:43] + "%3D", "tok-azure-sas-"},
	{"Cookie: PHPSESSID=%s", keyHex[:26], "tok-session-"},
	{"Set-Cookie: JSESSIONID=%s; Path=/", strings.ToUpper(keyHex[:32]), "tok-session-"},
	{`{"name":"connect.sid","value":"%s"}`, "s%3A" + keyChars[:40], "tok-session-"},
	{"X-CSRF-Token: %s", keyChars[:40], "tok-csrf-"},
	{`<input name="authenticity_token" value="%s">`, keyChars[:40], "tok-csrf-"},
	{"X-Amz-Security-Token: %s", keyChars[:120], "tok-aws-session-"},
	{"session=%s", "ImMyYjM3YWJhN2RlNzg0.ZxYwVg.aBcDeFgHiJkLmNoPqRsTuVwXyZ0", "tok-session-"},
	{"csrf_token=%s", "ImMyYjM3YWJhN2RlNzg0.ZxYwVg.aBcDeFgHiJkLmNoPqRsTuVwXyZ0", "tok-csrf-"},
	{"Authorization: Bearer %s", keyChars[:40], "tok-bearer-"},
	// Next to a label, which finds them as any token.
	{"api_key: %s", "hf_" + strings.Repeat("aBcDeFgH", 5)[:34], "tok-huggingface-"},
	{"Authorization: Bearer %s", "ghp_" + keyChars[:36], "ghp_FAKE"},
	{"api_key: %s", "sk_test_" + keyChars[:24], "sk_test_FAKE"},
}

// The placeholder of a secret says whose or what it is.
func TestSecretKind_Shown(t *testing.T) {
	for _, c := range secretKinds {
		e := New(openStoreWith(t), DefaultDetectors()...)
		text := strings.Replace(c.text, "%s", c.secret, 1)
		sent, err := e.Tokenize(text)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sent, c.secret) || !strings.Contains(sent, c.want) {
			t.Errorf("%q sent as %q, not %s", text, sent, c.want)
		}
		if back := e.Detokenize(sent); back != text {
			t.Errorf("%q came back as %q", text, back)
		}
		if again, err := e.Tokenize(sent); err != nil || again != sent {
			t.Errorf("%q sent again as %q (%v)", sent, again, err)
		}
		if other, _ := New(openStoreWith(t), DefaultDetectors()...).Tokenize(sent); other != sent {
			t.Errorf("placeholder %q replaced by %q", sent, other)
		}
		// Still known where it stands without its label.
		if sent, _ := e.Tokenize("it was " + c.secret + " then"); strings.Contains(sent, c.secret) || !strings.Contains(sent, c.want) {
			t.Errorf("later %q sent as %q", c.secret, sent)
		}
	}
}

// A secret of an earlier version keeps its placeholder, and a blocked word is
// not shown in a new one.
func TestSecretKind_OldAndBlocked(t *testing.T) {
	id, old := keyHex[:26], "tok-bearer-0123456789abcdef0123456789abcdef"
	e := New(openStoreWith(t, storedValue{id, old, tokenstore.EntityBearerToken}), DefaultDetectors()...)
	text := "Cookie: PHPSESSID=" + id
	if sent, err := e.Tokenize(text); err != nil || sent != "Cookie: PHPSESSID="+old || e.Detokenize(sent) != text {
		t.Errorf("sent as %q (%v)", sent, err)
	}
	e = blockEngine(t, openStoreWith(t), [2]string{"", "session"})
	text = "Cookie: PHPSESSID=" + id
	if sent, err := e.Tokenize(text); err != nil || !strings.Contains(sent, "tok-bearer-") || e.Detokenize(sent) != text {
		t.Errorf("with the word blocked sent as %q (%v)", sent, err)
	}
}

// Text that only begins like a key stays readable.
func TestKeyKind_NotAKey(t *testing.T) {
	e := New(openStoreWith(t), DefaultDetectors()...)
	for _, text := range []string{
		"glrt-runner", "the glft-table of glpat-", "rzp_test_mode", "whsec_ is the prefix", "whsec_your_webhook_secret_goes_here", "CCIPRJ_NAME",
		"SK1234567890", "task SK" + strings.ToUpper(keyHex[:32]), "glrt-the-name-of-a-runner-in-prose", "class=\"glwt-panel-header-with-a-long-name\"",
	} {
		if sent, err := e.Tokenize(text); err != nil || sent != text {
			t.Errorf("%q sent as %q (%v)", text, sent, err)
		}
	}
}
