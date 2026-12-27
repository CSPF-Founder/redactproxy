package redact

import (
	"strings"
	"testing"
)

// The part behind "whsec_" is base64 at Svix and the services that use it.
func TestWebhookSecret_Base64(t *testing.T) {
	for _, body := range []string{
		"B7dGk2QwXz9+LmR4tYv8/HcN3sJp6FaE", "B7dGk2QwXz9mLmR4tYv8HcN3sJp6Fa/+", "B7dGk2QwXz9mLmR4tYv8HcN3sJp6FaE+", "B7dGk2QwXz9mLmR4tYv8HcN3sJp6FaEuAb/dEf12==",
		"B7dGk2QwXz9mLmR4tYv8HcN3sJp6FaEuAbdEf1234c=", keyChars[:86] + "==", keyChars[:32],
	} {
		checkKeyHidden(t, "", "whsec_"+body)
		checkKeyHidden(t, "secret = ", "whsec_"+body)
		// Written in a string of JSON, or in a link.
		for _, slash := range []string{`\/`, "%2F"} {
			e, _ := newTestEngine(t)
			in := `{"secret":"whsec_` + strings.ReplaceAll(body, "/", slash) + `"}`
			out, _ := e.Tokenize(in)
			if strings.Contains(out, body[len(body)-6:]) {
				t.Errorf("%q sent as %q", in, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q restored as %q", in, back)
			}
		}
	}
	// Two of them, one behind the other.
	e, _ := newTestEngine(t)
	one, two := "whsec_"+keyChars[:32], "whsec_"+keyChars[5:37]
	if out, _ := e.Tokenize(one + "/" + two); strings.Contains(out, keyChars[10:30]) || e.Detokenize(out) != one+"/"+two {
		t.Errorf("sent as %q", out)
	}
	for _, text := range []string{"whsec_your_webhook_secret_goes_here", "whsec_xxxxxxxx", "whsec_...", "set STRIPE_WEBHOOK_SECRET=whsec_your_webhook_secret_goes_here"} {
		if out, _ := e.Tokenize(text); out != text {
			t.Errorf("%q sent as %q", text, out)
		}
	}
}
