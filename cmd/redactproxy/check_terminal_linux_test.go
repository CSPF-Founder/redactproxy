package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openTerminal returns the two ends of a pseudo-terminal.
func openTerminal(t *testing.T) (user, program *os.File) {
	t.Helper()
	user, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(user.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(user.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	program, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = program.Close(); _ = user.Close() })
	return user, program
}

// checkTyped runs `check` with keys typed into a terminal, and returns
// what it writes. It fails if check waits for more.
func checkTyped(t *testing.T, keys string) (stdout, stderr string) {
	t.Helper()
	t.Chdir(t.TempDir())
	user, program := openTerminal(t)
	go func() { _, _ = io.Copy(io.Discard, user) }() // the terminal's echo

	in, out, errOut := os.Stdin, os.Stdout, os.Stderr
	defer func() { os.Stdin, os.Stdout, os.Stderr = in, out, errOut }()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin, os.Stdout, os.Stderr = program, outW, errW
	outCh, errCh, done := make(chan string, 1), make(chan string, 1), make(chan error, 1)
	drain := func(r *os.File, ch chan string) { b, _ := io.ReadAll(r); ch <- string(b) }
	go drain(outR, outCh)
	go drain(errR, errCh)
	go func() { done <- runCheck(nil) }()
	// Typed in pieces, as a paste arrives: one long write would fill the
	// terminal's own buffer.
	for i := 0; i < len(keys); {
		n := strings.IndexAny(keys[i:], "\n\x04") + 1
		if n == 0 {
			n = len(keys) - i
		}
		if _, err := user.WriteString(keys[i : i+n]); err != nil {
			t.Fatal(err)
		}
		i += n
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("still waiting after %.60q", keys)
	}
	_ = outW.Close()
	_ = errW.Close()
	return <-outCh, <-errCh
}

func TestCheck_Terminal(t *testing.T) {
	const cutOff = "may have been cut off"
	long := func(n int) string { return "host 10.20.30.40 " + strings.Repeat("a", n-17) }
	for name, c := range map[string]struct {
		keys, out string // out with "IP" for the replaced address
		says, not []string
	}{
		"no Enter":        {"host 10.20.30.40\x04", "host IP", []string{"Ctrl-D\n\nWould be sent:\n", "ip_network"}, []string{cutOff, "Nothing"}},
		"Enter":           {"host 10.20.30.40\n\x04", "host IP\n", []string{"Ctrl-D\nWould be sent:\n"}, []string{cutOff}},
		"several lines":   {"a\nhost 10.20.30.40\nb\x04", "a\nhost IP\nb", nil, nil},
		"empty line":      {"a\n\nhost 10.20.30.40\n\x04", "a\n\nhost IP\n", nil, nil},
		"Ctrl-D at once":  {"\x04", "", []string{"Nothing would be replaced"}, []string{cutOff}},
		"long line":       {long(4000) + "\nend\x04", strings.Replace(long(4000), "10.20.30.40", "IP", 1) + "\nend", nil, []string{cutOff}},
		"line cut off":    {long(5000) + "\nend\x04", strings.Replace(long(4095), "10.20.30.40", "IP", 1) + "\nend", []string{cutOff, "redactproxy check <file>"}, nil},
		"cut, no Enter":   {long(5000) + "\x04", strings.Replace(long(4095), "10.20.30.40", "IP", 1), []string{cutOff}, nil},
		"reserved name":   {"see www.example.org\x04", "see www.example.org", []string{"example.org is a reserved documentation name", "acmebank.com"}, nil},
		"reserved, found": {"example.com 10.20.30.40\x04", "example.com IP", nil, []string{"reserved"}},
		"reserved IP":     {"ping 192.0.2.7\x04", "ping 192.0.2.7", []string{"192.0.2.7 is a reserved documentation address"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr := checkTyped(t, c.keys)
			got := strings.ReplaceAll(stdout, "198.18.0.40", "IP")
			if got != c.out {
				t.Errorf("printed %d characters: %.80q...\nwant %d: %.80q...", len(got), got, len(c.out), c.out)
			}
			for _, s := range c.says {
				if !strings.Contains(stderr, s) {
					t.Errorf("%q missing from:\n%s", s, stderr)
				}
			}
			for _, s := range c.not {
				if strings.Contains(stderr, s) {
					t.Errorf("%q in:\n%s", s, stderr)
				}
			}
		})
	}
}

// Piped input keeps its own way: no heading, no hint.
func TestCheck_Piped(t *testing.T) {
	t.Chdir(t.TempDir())
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	in, errOut := os.Stdin, os.Stderr
	defer func() { os.Stdin, os.Stderr = in, errOut }()
	os.Stdin, os.Stderr = r, errW
	_, _ = w.WriteString("see example.com " + strings.Repeat("a", 5000))
	_ = w.Close()
	err = runCheck(nil)
	_ = errW.Close()
	said, _ := io.ReadAll(errR)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Would be sent", "reserved", "cut off", "Paste"} {
		if strings.Contains(string(said), s) {
			t.Errorf("%q in:\n%s", s, said)
		}
	}
}
