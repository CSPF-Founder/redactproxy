package tokenstore

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestOwnersByName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		real string
		typ  EntityType
	}{{"zbank.net", EntityDomain}, {"zbank.com", EntityDomain}, {"zbank.com", EntityDomain}, {"jane.roe@zbank.com", EntityEmailLocal}, {"Jane.Roe", EntityEmailLocal}, {"pw", EntityPassword}} {
		if _, err := s.MintAndRegisterSpan([]string{v.real}, []EntityType{v.typ}, func(t []string) string { return t[0] }); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, domains ...string) {
		t.Helper()
		if got := s.DomainsNamed("zbank"); !slices.Equal(got, domains) {
			t.Errorf("%s: %q, want %q", when, got, domains)
		}
		if got := s.AddressesOf("jane.roe"); !slices.Equal(got, []string{"jane.roe@zbank.com"}) {
			t.Errorf("%s: %q", when, got)
		}
	}
	check("new", "zbank.net", "zbank.com")
	_ = s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	check("read again", "zbank.net", "zbank.com") // in the order they were seen
	if _, err := s.Delete("zbank.net"); err != nil {
		t.Fatal(err)
	}
	check("one removed", "zbank.com")
}
