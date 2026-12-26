package redact

import "testing"

func TestPasswordOption_WithASpace(t *testing.T) {
	const pw = "Winter7!xR"
	var cases []leakCase
	for _, in := range []string{"tool --password " + pw, "tool --pass " + pw + " -v", "tool --password '" + pw + "'", `tool --pass "` + pw + `" x`, "a.txt:12:tool --password " + pw, "$ ./x.sh --user bob --password " + pw + "; ls", `{"cmd":"tool --password ` + pw + `\n"}`, `{"cmd":"tool --password \"` + pw + `\""}`,
		"tool \\\n  --password \\\n  " + pw, "`tool --password " + pw + "`", "(tool --password " + pw + ")", `["tool", "--password", "` + pw + `"]`, "'--pass', '" + pw + "',"} {
		cases = append(cases, leakCase{in, in, []string{pw}, []string{"--pass"}})
	}
	runLeakCases(t, append(cases, leakCase{"letters before an option", "tool --password summerlamp --host x", []string{"summerlamp"}, []string{" --host x"}},
		leakCase{"short", "tool --password hunter2", []string{"hunter2"}, nil}, leakCase{"letters in quotes", "tool --password 'summerlamp'", []string{"summerlamp"}, nil}))
	runLeakCases(t, same("tool --password --user bob7", "tool --password -u bob7", "tool --password-file /etc/pw7", "tool --password $PW1", "tool --password ${PW1}", `tool --password "$PW1"`, "tool --password pass7.txt", "tool --password ./pw7", "tool --password /etc/pw7", "tool --password @pw7.txt",
		"the --password option is new", "through the --newpassword parameter, or", "use --password to set it", "--password <pass1>", "--password string   the password", "usage: x [--password PASSWORD] [--host H]", "--password PASSWORD2 --host", "x --password {pass1}", "x --password %PASS1%", "x --password {{ pw1 }}", "x --password (get-pw2)", "x --password $(cat pw1)", "x --password args.password2",
		`parser.add_argument("--password", "-p", help="x")`, `add_argument("--password", type=str)`, "--password=\n", "tool --pass\n  file2", "--pass xxxxxx", "cat x | tool --password-stdin user7", "--password SHA256", "the --password flag --user needs"))
}
