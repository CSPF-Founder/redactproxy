package redact

import (
	"strings"
	"testing"
)

// Names in code with digits in them are no secrets, and are not known after.
func TestAppSecrets_NamesInCode(t *testing.T) {
	names := []string{"Ed25519PrivateKey", "X509Certificate2", "AES256Key", "X25519SharedSecret", "RSA2048PrivateKey", "ed25519PrivateKey", "Sha256HashKey", "secp256k1PrivateKey", "Base64UrlString", "P256SigningKey", "HMACSHA256Key", "ECDSAP384SigningKey", "ChaCha20Poly1305Key", "Pkcs8PrivateKey", "OAuth2AccessToken", "Ed25519PrivateKeyParameters", "aes256GcmKey"}
	for _, n := range names {
		for _, form := range []string{"def sign(private_key: %, x): pass", "private_key = %;", "signing_key: %", `"encryption_key": "%"`, "val session_key: % = x", "12:  private_key: %,", "let master_key: &%;", "clientSecret = %"} {
			in := strings.Replace(form, "%", n, 1)
			e, _ := newTestEngine(t)
			if out, err := e.Tokenize(in); err != nil || out != in {
				t.Errorf("%q -> %q, %v", in, out, err)
			}
		}
	}
	runLeakCases(t, same("session_key = generateAES256Key()", "signing_key = LoadKey2FromStore(path, 1)", "private_key=rsa2048Generate(x)", "jwt_secret = Config.LoadV2Secret()", "session_key: makeKeyV2FromSeed(x)"))
}

func TestAppSecrets_NextToCode(t *testing.T) {
	for _, v := range []string{"Xy7pQ2mN8vR4tL1z", "SuperSecretKey123", "Winter2024Harbor", "aB3dE5fG7hJ9kL1mN3", "Sha7pQ2mN8vR4tL1z", "k3yRSA9xQ2mN8vR4", "Zx9AES256qPw7LmN2"} {
		for _, form := range []string{"jwt_secret = \"%\"", "JWT_SECRET=%", "signing_key: %", "private_key=% (old)"} {
			in := strings.Replace(form, "%", v, 1)
			e, _ := newTestEngine(t)
			if out, err := e.Tokenize(in); err != nil || strings.Contains(out, v) {
				t.Errorf("%q -> %q, %v", in, out, err)
			}
		}
	}
}
