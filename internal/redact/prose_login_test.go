package redact

import "testing"

func TestProse_LoggedInAs(t *testing.T) {
	runLeakCases(t, same("logged in as root@web01", "login as svc_backup2@db01", "authenticated as jroe#4", "signed in as Admin2024", "Logged in as deploy-1!", "login as: root@web01", "credentials as root@web01", "logged in with root@web01", "login using admin@fs02", "logging in as `root@web01`"))
	runLeakCases(t, []leakCase{
		{"a user and a password", "logged in as bob:Winter7!xR", []string{"Winter7!xR"}, []string{"logged in as bob:"}},
		{"with", "logged in with Winter7!xR", []string{"Winter7!xR"}, nil},
		{"with a user", "authenticated using bob:Winter7!xR ok", []string{"Winter7!xR"}, []string{"bob:"}},
	})
}
