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
		{"tool --user=bob --pass=Harbor7Lamp --x", "Harbor7Lamp"},
		{"--pass=Harbor7Lamp", "Harbor7Lamp"},
		{"the password is admin123", "admin123"},
		{"The password was summer2024.", "summer2024"},
		{"pass=Harbor.Lamp42!", "Harbor.Lamp42!"},
		{"the password is Winter@2024x", "Winter@2024x"},
		{"logged in with Harbor@2024 on", "Harbor@2024"},
		{"password is Max_Len=1x!", "Max_Len=1x!"},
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
		"--pass=${PASS}", "pass=${PASS}", "--pass=$PASS", "--bypass=Harbor7Lamp", "bypass=Harbor7Lamp", "--pass=second", "--pass=2",
		"password is required", "password is step2", "the password is field1234567", "password is windows2019", "password is sha512", "the password is option12", "password is admin", "password is md5crypt",
		"if pass=self.passwordV2 then", "pass=os.environ", "pass=config.Password2", "pass=args.db_pass1", "pass=getPass1()", "pass=InstCombinePass2", "pass=Mem2RegPass1", "pass=user.Pass_1;", "password is config.Password2", "password is env:DB_PASS_V2",
		"password is Argon2id-derived", "password is HMAC-SHA256-signed", "password is PBKDF2-SHA512", "The password is SHA-256(salt)", "password is 12+chars", "the password was 100%-random", "password set to max_len=128",
		"authenticate using curve25519-sha256@libssh.org", "logged in with ed25519-sk@openssh.com", "login with npm_config_registry=1", "log in with 2FA+SMS", "password is AES-256-GCM", "login using RSA4096+SHA512",
		"first pass = Loop1Unroll", "-pass=x86_64", "the password was changed on 2024-01-02", "Password is 'required'", "password is `PASSWORD`", "password is null1",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}

func TestMoreSecretForms(t *testing.T) {
	const sess = "IQoJb3JpZ2luX2VjEJr//////////wEaCXVzLWVhc3QtMSJHMEUCIQDk3Zb7l0x8WQvN2h5m1u4T9y6r3s0p7K2v5c8J1f4g7QIgB3n6M9b2V5c8X1z4L7k0J3h6G9f2D5s8A1p4O7i0U3y6T9r2E5w8Q1"
	const sha1 = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
	for _, tt := range [][2]string{
		{"aws_session_token = " + sess, sess},
		{"export AWS_SESSION_TOKEN=" + sess, sess},
		{`"SessionToken": "` + sess + `"`, sess},
		{"X-Amz-Security-Token: " + sess, sess},
		{`{"passwordHash":"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA=="}`, "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA=="},
		{"password_hash: pbkdf2_sha256$600000$abcDEF123$Zm9vYmFyYmF6cXV4MTIz", "Zm9vYmFyYmF6cXV4MTIz"},
		{"password_hash = '" + sha1 + "'", sha1},
		{sha1 + ":Winter2024x\n", "Winter2024x"},
		{sha1 + ":Winter2024x\n", sha1},
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, tt[0]); strings.Contains(out, tt[1]) {
			t.Errorf("%q was sent as %q", tt[0], out)
		}
	}
	for _, text := range []string{
		`password_hash = db.Column(db.String(128), nullable=False)`, "passwordHash: string", "password_hash = hash_password(password1)", `"passwordHash": null`,
		"password_hash($password, PASSWORD_DEFAULT)", "passwordHash := computeHash(input, salt16)", "password_hash VARCHAR(255) NOT NULL",
		sha1 + ":README.md", sha1 + ":src/main1.go", sha1 + ":refs/heads/v1", sha1 + ":main.go:12:x", "aws_session_token = None", "AWS_SESSION_TOKEN=${TOKEN}", "aws_session_token=os.environ['AWS_SESSION_TOKEN']",
	} {
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); out != text {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
}
