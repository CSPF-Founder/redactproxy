package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestProsePasswords(t *testing.T) {
	for _, tt := range [][2]string{
		{"The password is Winter2024x.", "Winter2024x"},
		{"the admin password was P@ssw0rd, which", "P@ssw0rd"},
		{"password for svc_sql is 'hunter22'", "hunter22"},
		{"Password is **Harbor#Lamp42**", "Harbor#Lamp42"},
		{"password is `summer-2024`", "summer-2024"},
		{"The passphrase is Harbor#Lamp42 (from the share)", "Harbor#Lamp42"},
		{"it accepts the password of Harbor#Lamp42", "Harbor#Lamp42"},
		{"cracked: the password turned out to be Winter2024x", "Winter2024x"},
		{"logged in with Harbor#Lamp42 on DC01", "Harbor#Lamp42"},
		{`authenticated using "Harbor99Lamp" as bob`, "Harbor99Lamp"},
		{"I logged in with bob:Harbor#Lamp42 and", "Harbor#Lamp42"},
		{"user=bob&pass=Winter2024x&x=1", "Winter2024x"},
		{"https://a.example.com/login?u=1&pass=Harbor%23Lamp42", "Harbor%23Lamp42"},
		{"$user='x'; pass=Harbor#Lamp42", "Harbor#Lamp42"},
	} {
		e, _ := newTestEngine(t)
		out := hidden(t, e, tt[0])
		if strings.Contains(out, tt[1]) || !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
		if out := hidden(t, e, "again "+tt[1]+" here"); strings.Contains(out, tt[1]) {
			t.Errorf("%q was not stored on its own", tt[1])
		}
	}
	// An ordinary word must never become a password.
	for _, text := range []string{
		"The password is required.", "password is incorrect", "the password is Base64 encoded", "password is SHA256-hashed", "the password is 12 characters long",
		"password is stored as bcrypt2", "the password of the user", "the password of svc_sql01 is unknown", "the password of Administrator2 was reset",
		"logged in with Kerberos5", "logged in with OAuth2", "log in with Office365", "authenticated with NTLMv2", "logged in using SSH-RSA2048", "login with Windows10",
		"password is at least 8 chars", "password is case-sensitive", "Password is CVE-2024-1234", "password is $PASS", "the password is ${DB_PASS1}", "password is <password1>",
		"password is in config.php5", "password is utf-8", "password is /etc/pass1Wd", "the password is https://a.example.com/x1Y", "password is version 1.2.3b",
		"pass=12 fail=3", "pass=true", "pass=args1[0]", "pass=os.getenv('PASS1')", "pass=1:stats=x264.log", "pass=second", "test pass=3/5a", "pass=$1abcdef", "for pass=0; pass<2",
		"first pass = Loop1Unroll", "-pass=x86_64", "the password was changed on 2024-01-02", "Password is 'required'", "password is `PASSWORD`", "password is null1",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
