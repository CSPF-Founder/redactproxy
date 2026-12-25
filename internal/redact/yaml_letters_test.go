package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// The same letters in YAML, where names are often written small.
func TestYAMLPassword_LettersOnly(t *testing.T) {
	for _, text := range []string{
		"DB_PASSWORD: SUcvUSdCZXkgVoii", "db_password: SUcvUSdCZXkgVoii", "password: SUcvUSdCZXkgVoii", "  smtpPass: SUcvUSdCZXkgVoii # old", "env:\n  MYSQL_PWD: SUcvUSdCZXkgVoii\n  X: 1",
		"+  db_password: SUcvUSdCZXkgVoii\r\n", "-  DB_PASSWORD: SUcvUSdCZXkgVoii\n", `"  db_password: SUcvUSdCZXkgVoii\n  x: 1"`, "- db-passwd:   XkTrwqpBnZLsGdRv",
	} {
		e, store := newTestEngine(t)
		out := hidden(t, e, text)
		_, a := store.LookupToken("SUcvUSdCZXkgVoii")
		_, b := store.LookupToken("XkTrwqpBnZLsGdRv")
		if !strings.Contains(out, tokenstore.TokenPasswordPrefix) || !a && !b {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	unchanged(t, "password: readPassword", "db_password: getUserPassword", "db_password: changeme", "password: required", "DB_PASSWORD: ${DB_PASS}", "password: String", "password: PasswordField", "password: getPassword()",
		"password: NSString", "password: JWTAuthKey,", "password: SHAHash;", "password: XYZType | null", "passwordHasher: BcryptHasher", "bypass: SUcvUSdCZXkgVoii", "pass: SUcvUSdCZXkgVoii", "password: MyDatabasePassword", "f(password: SUcvUSdC)")
}
