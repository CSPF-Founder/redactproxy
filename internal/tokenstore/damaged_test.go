package tokenstore

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A damaged file is named and left as it is. It is not opened as an empty
// store, and does not end the program with a Go error.
func TestOpen_Damaged(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.db")
	s, err := Open(good)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		real := fmt.Sprintf("password-%d-%s", i, strings.Repeat("x", i))
		if _, err := s.MintAndRegisterSpan([]string{real}, []EntityType{EntityPassword}, func(tok []string) string { return tok[0] }); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 400 {
		if _, err := s.GetOrCreateToken(fmt.Sprintf("host-%d-%s", i, strings.Repeat("y", 60)), EntityCustomBlock); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	check := func(name string, bad []byte, mustFail bool) {
		t.Helper()
		n++ // a new path each time: a lock is kept until the program ends
		path := filepath.Join(dir, fmt.Sprintf("tokens%d.db", n))
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err == nil {
			if mustFail {
				t.Errorf("%s: opened, with %d values", name, len(s.real2token))
			}
			_ = s.Close()
			return
		}
		if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "damaged") || !strings.Contains(err.Error(), "backup") {
			t.Errorf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(after, bad) {
			t.Errorf("%s: the file was changed", name)
		}
	}
	for _, n := range []int{0, 1, 100, 4096, 8192, 16384, 32768, 65536, len(data) / 2, len(data) - 1} {
		if n < len(data) {
			check(fmt.Sprintf("cut to %d bytes", n), data[:n], n < 65536)
		}
	}
	check("text", bytes.Repeat([]byte("not a database\n"), 4000), true)
	check("zeros", make([]byte, len(data)), true)
	rnd := rand.New(rand.NewSource(1))
	for i := range 60 {
		bad := bytes.Clone(data)
		at := rnd.Intn(len(bad)/4096) * 4096
		_, _ = rnd.Read(bad[at:min(len(bad), at+4096)])
		check(fmt.Sprintf("noise %d at %d", i, at), bad, false)
	}
	// The good one still opens, and so does a new one.
	if s, err = Open(good); err != nil || len(s.real2token) != 460 {
		t.Fatalf("%v", err)
	}
	_ = s.Close()
}
