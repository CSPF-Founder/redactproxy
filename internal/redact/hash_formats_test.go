package redact

import (
	"strings"
	"testing"
)

func TestPentestHashFormats(t *testing.T) {
	krb := "$krb5tgs$23$*svc$LAB$x*$" + strings.Repeat("ab12", 12)
	apr := "$apr1$abcdefgh$" + strings.Repeat("aB", 11)
	php := "$P$" + strings.Repeat("Bc3", 10) + "x"
	my := "*" + strings.Repeat("A1B2C3D4", 5)
	ms05, ms12 := "0x0100"+strings.Repeat("a1", 24), "0x0200"+strings.Repeat("a1", 68)
	dcc := strings.Repeat("a1b2", 8)
	runLeakCases(t, []leakCase{
		{"kerberoast", krb, []string{strings.Repeat("ab12", 12)}, nil},
		{"apache", "admin:" + apr, []string{apr}, []string{"admin:"}},
		{"wordpress", "admin | " + php + " |", []string{php}, nil},
		{"mysql", "root:" + my, []string{my}, nil},
		{"mysql table", "| root | " + my + " |", []string{my}, nil},
		{"mssql 2005", "sa " + ms05, []string{ms05}, nil},
		{"mssql 2012", "sa " + ms12, []string{ms12}, nil},
		{"dcc2", "$DCC2$10240#bob#" + dcc, []string{dcc}, []string{"$DCC2$10240#bob#"}},
		{"aspxauth", ".ASPXAUTH=" + strings.Repeat("A1B2", 10), []string{strings.Repeat("A1B2", 10)}, nil},
	})
	runLeakCases(t, same("0x0100", "echo $PATH$HOME", "x = a *DEADBEEF"))
}
