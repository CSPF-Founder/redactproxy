package redact

import (
	"strings"
	"testing"
)

func TestWeakSecret_BehindANameInCapitals(t *testing.T) {
	var cases []leakCase
	for _, v := range []string{"supersecretkey123", "my-jwt-s3cret-value", "Harbor!Lamp", "s3cr3tk3y", "winter_2024_harbor", "keyboard-cat-7"} {
		for _, form := range []string{"JWT_SECRET=%", `JWT_SECRET: "%"`, "export SESSION_SECRET='%'", "12:APP_SECRET_KEY=%", `{"JWT_SECRET":"%"}`, "JWT_SIGNING_KEY=%\nX=1"} {
			in := put1(form, v)
			cases = append(cases, leakCase{in, in, []string{v}, nil})
		}
	}
	runLeakCases(t, cases)
	runLeakCases(t, same("JWT_SECRET=changeme", "NT_STATUS_NO_TRUST_LSA_SECRET = 0xc000018a", "NO_LSA_SECRET=0xC000018AL", "JWT_SECRET=required", "JWT_SECRET=changeme123", "JWT_SECRET=change-me-1", "JWT_SECRET=your-jwt-secret-1", "JWT_SECRET=process.env.JWT2", "JWT_SECRET=${JWT_SECRET2}", "JWT_SECRET=JWT_SECRET_V2", "JWT_SECRET=config.jwtSecret2",
		"JWT_SECRET = getSecretV2()", "JWT_SECRET=/run/secrets/jwt2", "JWT_SECRET: str2 = x", "JWT_SECRET=<secret-1>", "JWT_SECRET=example-secret-1", "TLS_SECRET=ingress-tls-2024", "JWT_SECRET=vault:secret/data/jwt2", "JWT_SECRET=Ed25519PrivateKey", "JWT_SECRET_NAME=my-secret-2", "JWT_SECRET=xxxxxxxx1", "JWT_SECRET=placeholder1", "JWT_SECRET=random32chars", "JWT_SECRET=secretKeyV2"))
}

func put1(form, value string) string { return strings.Replace(form, "%", value, 1) }
