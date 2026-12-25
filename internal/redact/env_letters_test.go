package redact

import (
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// Letters alone, mixed as nobody names anything, behind a name in capitals.
func TestEnvPassword_LettersOnly(t *testing.T) {
	for _, text := range []string{"DB_PASSWORD=SUcvUSdCZXkgVoii", "export MYSQL_PASSWORD=SUcvUSdCZXkgVoii", "PGPASSWORD=qWeRtYuIoPaS psql", "SMTP_PASS=kXvTzQpLm\nX=1", `["DB_PASSWORD=SUcvUSdCZXkgVoii"]`,
		"export MYSQL_PWD=SUcvUSdCZXkgVoii", `SMTP_PASS="SUcvUSdCZXkgVoii"`, "SMTP_PASS='SUcvUSdCZXkgVoii'", "+DB_PASSWORD=SUcvUSdCZXkgVoii", "-export MYSQL_PWD='SUcvUSdCZXkgVoii'",
		"DB_PASSWORD=XkTrwqpBnZLsGdRv", "+SMTP_PASS=hTRkmzwPqXvbLnDc"} { // with four small letters in a row
		e, _ := newTestEngine(t)
		if out := hidden(t, e, text); !strings.Contains(out, tokenstore.TokenPasswordPrefix) {
			t.Errorf("%q was sent as %q", text, out)
		}
	}
	unchanged(t, "DB_PASSWORD=dbPassword", "PASSWORD=getUserPassword", "DB_PASSWORD=MyDatabasePassword", "db_password=SUcvUSdCZXkgVoii", "DB_PASSWORD = readConfig", "DB_PASSWORD=changeme", "PASSWORD=PASSWORD", "DB_PASSWORD=settings.DbPassWd", "RESET_PASSWORD=ResetPasswordView", "DB_PASSWORD=YourPassword",
		"DB_PASSWORD=required", "DB_PASSWORD=${DB_PASS}", "DB_PASSWORD=$DB_PASS", "DB_PASSWORD=getPassword()", "DB_PASSWORD=userPasswordInput", "PASSWORD_FIELD=passwordInput", "PASSWORD_HASHER=BcryptHasher",
		"+DB_PASSWORD=changeme", "-DB_PASSWORD=${DB_PASS}", "DB_PASSWORD=HTTPServerPassword", "DB_PASSWORD=SetLastErrorOfFile", "DB_PASSWORD=GetShortPathNameW", "DB_PASSWORD=sizeOfKinfoFile")
}
