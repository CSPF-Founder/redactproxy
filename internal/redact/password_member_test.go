package redact

import "testing"

func TestPassword_MemberInCode(t *testing.T) {
	runLeakCases(t, same("password=self.passwordV2", "password = self.passwordV2,", "password: config.dbPass2", "password=args.pw2)", "db_password = settings.DB_PASSWORD_2", "password=this.form.password1;", "password => $this->password2", "password: Config::PASS_2", "12:    password=self.passwordV2", "passwd = opts.secret2"))
	runLeakCases(t, []leakCase{
		{"a dot in one", "password=Harbor.Lamp7", []string{"Harbor.Lamp7"}, nil},
		{"two dots", "password: Winter.is.Cold7", []string{"Cold7"}, nil},
		{"in quotes", `password="self.passwordV2"`, []string{"passwordV2"}, nil},
	})
}
