//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// ignoreBackgroundTerminalRead stops the kernel from suspending the
// whole proxy when the console reads the terminal from a background
// job; the read fails with EIO instead, which consoleLoop expects.
func ignoreBackgroundTerminalRead() {
	signal.Ignore(syscall.SIGTTIN)
}

// stdinIsForeground reports whether this process's group is the
// terminal's foreground group. If that can't be determined it reports
// true, so the console behaves as it would without the check.
func stdinIsForeground() bool {
	pgrp, err := unix.IoctlGetInt(int(os.Stdin.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return true
	}
	return pgrp == unix.Getpgrp()
}
