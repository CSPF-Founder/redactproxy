package redact

import (
	"strings"
	"testing"
)

func TestPassword_InTheNextString(t *testing.T) {
	var cases []leakCase
	for _, in := range []string{`x = 'password=' + 'Harbor!Lamp42'`, `x = 'password=' + 'Harbor!Lamp42='`, `x = 'password=' + '&Harbor!Lamp42&'`, `x = 'password=' + '/Harbor!Lamp42.txt'`, `print('password:', 'Harbor!Lamp42')`, `log("password: ", "Harbor!Lamp42", 1)`, `$q = "password=" . 'Harbor!Lamp42';`, `12:  x = 'password=' + "Harbor!Lamp42"`,
		`"password=" & "Harbor!Lamp42"`, `f"password={'Harbor!Lamp42'}"`, `f'password: {"Harbor!Lamp42"} x'`, `f("password=", "ab/cd9XyZHarbor!Lamp42")`, `s = "x;password=" & "Harbor!Lamp42" & ";y"`} {
		cases = append(cases, leakCase{in, in, []string{"Harbor!Lamp42"}, nil})
	}
	runLeakCases(t, cases)
	runLeakCases(t, same(`case "password=" "user=")`, `["password=" "username="]`, `"password: " "please enter"`, `f"password={'yes'}"`, `f"password={os.environ['DB_PASS2']}"`,
		`f"password={cfg['db']}"`, `<Input type="password" password={"text"} />`, `password={'type': 'string'}`, `echo "password=" "$PW1"`, `"password=" & "&user="`, `printf("password: " "%s\n", p);`, `"password=" "SHA256"`, `"password=" "x=1&y=2"`,
		// What is searched for, and where.
		`grep -rn "password=" "src/config2.py"`, `grep "password=" "access.log.1"`, `rg "password=" "*.xml" "*.config"`, `findstr /si "password=" "*.config"`, `grep "password=" "results/2024-10-01.txt"`, `"Password:" "Must be 12 characters"`,
		`run(["grep", "-rn", "password=", "src/config2.py"])`, `["rg", "password=", "*.config2"]`, `re.search("password=", "access.log.1")`, `["grep", "password=", "/var/log/app2"]`, `["grep", "password=", "./conf2"]`, `show("Password:", "Must be 12 characters")`, `"password=" + "&user="`))
}

// Whatever may be a password stays hidden, however much it looks like code.
func TestPassword_InDoubtHidden(t *testing.T) {
	passwords := []string{"Harbor!Lamp42", "+Harbor7lamp=", ",Harbor7lamp,", ")Harbor7lamp+", "+ Harbor7lamp +", "+Harborlamp+", ")Harborlamp(", "+ Harbor lamp +", ", Harbor#lamp, (", "=Harbor lamp,", "+val(Harbor7lamp", "print+Harbor7lamp", "JSON!Harbor7lamp("}
	for _, form := range []string{"password='%'", `{"password": "%"}`, `'{"password":"%"}'`, "bash -c 'tool --password='%''", `bash -c "tool --password=\"%\""`, "don't use password='%' now", "echo 'x; password='%'; y'", "'tis password: '%'"} {
		for _, p := range passwords {
			in := strings.Replace(form, "%", p, 1)
			e, _ := newTestEngine(t)
			out := mustTokenize(t, e, in)
			if strings.Contains(out, "lamp") || strings.Contains(out, "Lamp") {
				t.Errorf("%q -> %q", in, out)
			}
			if back := e.Detokenize(out); back != in {
				t.Errorf("%q -> %q restored to %q", in, out, back)
			}
		}
	}
}
