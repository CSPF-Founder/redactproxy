package tokenstore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplies_FirstIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []string{"one", "two"} {
		if err := s.SaveReply("sig", "text", Reply{Original: original}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveReply("sig2", "text", Reply{Original: "three"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for sig, want := range map[string]string{"sig": "one", "sig2": "three", "": ""} {
		if r, ok := s.LookupReply(sig, "text"); r.Original != want || ok != (want != "") {
			t.Errorf("%q: %+v, %v", sig, r, ok)
		}
	}
	if err := s.SaveReply("sig", "text", Reply{Original: "four"}, func(old Reply) bool { return old.Original == "one" }); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.LookupReply("sig", "text"); r.Original != "four" {
		t.Errorf("not replaced: %+v", r)
	}
}

func TestReplies_FileSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.db.NoSync = true // for speed; the size is the same
	pad := strings.Repeat("some more words of a usual note ", 8)
	for i := range 10_000 {
		text := fmt.Sprintf("note %d about www.acmebank.com, %s", i, pad)
		if err := s.SaveReply(fmt.Sprintf("sig%d", i), text, Reply{Original: text}, nil); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > 16<<20 {
		t.Errorf("10,000 notes of 300 bytes take %d KB, %v", info.Size()>>10, err)
	}
	t.Logf("10,000 notes of 300 bytes take %d KB", info.Size()>>10)
}
