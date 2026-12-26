package redact

import "testing"

func TestProse_ColonAfterIs(t *testing.T) {
	runLeakCases(t, []leakCase{
		{"is:", "The password is: Winter7!xR", []string{"Winter7!xR"}, []string{"The password is: "}},
		{"was:", "the old password was: Winter7!xR.", []string{"Winter7!xR"}, nil},
		{"of a user", "Password for bob is: Winter7!xR\nnext", []string{"Winter7!xR"}, []string{"\nnext"}},
		{"quoted", "password is: \"Winter7!xR\"", []string{"Winter7!xR"}, nil},
		{"no space", "password is:Winter7!xR", []string{"Winter7!xR"}, nil},
	})
	runLeakCases(t, same("The password is: required", "the password is: not set", "the password was: SHA256-hashed", "password is: self.passwordV2", "password is: $PW1"))
}
