//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The token file of `check` holds real values, so it must not stay behind
// when the output is cut off ("| head") or on Ctrl-C.
func TestCheck_LeavesNoTokenFile(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "redactproxy")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	big := filepath.Join(t.TempDir(), "big.txt")
	var b strings.Builder
	for b.Len() < 1<<20 {
		b.WriteString("host web01.acmebank.com at 10.1.2.3 password=Winter#2024x and some more text on the line\n")
	}
	write(t, big, b.String())
	left := func(tmp string) []string {
		found, _ := filepath.Glob(filepath.Join(tmp, "redactproxy-check-*"))
		return found
	}
	start := func(tmp string) (*exec.Cmd, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "check", "--data-dir", t.TempDir(), big)
		cmd.Dir, cmd.Env = t.TempDir(), append(os.Environ(), "TMPDIR="+tmp)
		cmd.Stdout, cmd.Stderr = w, &bytes.Buffer{}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		return cmd, r
	}

	tmp := t.TempDir()
	cmd, r := start(tmp)
	if _, err := r.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	_ = r.Close() // as head does
	_ = cmd.Wait()
	if l := left(tmp); len(l) > 0 {
		t.Errorf("after a closed pipe: %v", l)
	}

	tmp = t.TempDir()
	cmd, r = start(tmp)
	for range 500 {
		if len(left(tmp)) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = cmd.Process.Signal(syscall.SIGINT)
	_ = cmd.Wait()
	_ = r.Close()
	if l := left(tmp); len(l) > 0 {
		t.Errorf("after Ctrl-C: %v", l)
	}
}
