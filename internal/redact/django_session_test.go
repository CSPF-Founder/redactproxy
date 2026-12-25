package redact

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestDjangoSession(t *testing.T) {
	const key = "8sxu2fnegf3th0y46clhj1n0" + "sb57a3by"
	packed := ".eJyrVopPLC3JiC8tTi2Kz0xRslIyVNJBFktKTM5OzQNJpGQl5qXn6yXn55UUZSbpgZToQWWL9XzzU1JznKBqUQzISCzOAOpOTDI0ogQr1QIABOU4rQ:1xhBek:" + "QABpRGGwLbaiMxRZMLLFWDdtMcBLeRiavB_F6iGuC9Q"
	plain := "eyJhIjoxfQ:1xhBek:" + "HZbS1XJhU9mCHf1ee14wbJmtx_in1YbN6k4OI1VYCZ4"
	empty := "e30:1xhBek:" + "lvfjPSSd8hsn4UQX83B8Plg8PP9It3cVGYWtp-maRrk"
	sha1 := "eyJhIjoxfQ:1kLmNo:" + "HZbS1XJhU9mCHf1ee14wbJmtx_i"
	old := base64.StdEncoding.EncodeToString([]byte("3f2a9c0b1d4e5f60718293a4b5c6d7e8f9012345:" + `{"_auth_user_id":"1","_auth_user_hash":"ab"}`))
	for _, c := range [][]string{
		{"INSERT INTO `django_session` VALUES ('" + key + "','" + packed + "','2026-12-30 10:00:00.000000');", key, packed}, {key + "|" + plain + "|2026-12-30 10:00:00", key, plain}, {" " + key + " | " + packed + " | 2026-12-30", key, packed},
		{key + "\t" + empty + "\t2026-12-30", key, empty}, {"('" + key + "', '" + old + "', '2019-12-30')", key, old}, {"sessionid=" + packed + "; Path=/", packed}, {"Set-Cookie: sessionid=\"" + plain + "\"", plain}, {"data: " + sha1, sha1},
		{"x=" + strings.ReplaceAll(packed, ":", "%3A") + "&b=1", strings.ReplaceAll(packed, ":", "%3A")}, {`{"session_data":"` + packed + `"}`, packed}, {"+" + old, old},
	} {
		sent, back := sendOnce(t, c[0])
		for _, secret := range c[1:] {
			if strings.Contains(sent, secret) || strings.Contains(sent, secret[len(secret)-20:]) {
				t.Errorf("%q was sent as %q", secret, sent)
			}
		}
		if back != c[0] || !strings.Contains(sent, tokenstore.TokenItsdangerousPrefix) {
			t.Errorf("%q was sent as %q and came back as %q", c[0], sent, back)
		}
	}
	unchanged(t, "eyJhIjoxfQ:1xhBek:short", "a:1xhBek:QABpRGGwLbaiMxRZMLLFWDdtMcBLeRiavB_F6iGuC9Q", "key "+key, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("some text ", 12))))
}
