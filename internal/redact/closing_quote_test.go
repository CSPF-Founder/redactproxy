package redact

import (
	"strings"
	"testing"
)

func TestPassword_InTheNextString(t *testing.T) {
	var cases []leakCase
	for _, in := range []string{`x = 'password=' + 'Harbor!Lamp42'`, `print('password:', 'Harbor!Lamp42')`, `log("password: ", "Harbor!Lamp42", 1)`, `$q = "password=" . 'Harbor!Lamp42';`, `12:  x = 'password=' + "Harbor!Lamp42"`} {
		cases = append(cases, leakCase{in, in, []string{"Harbor!Lamp42"}, nil})
	}
	runLeakCases(t, cases)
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
