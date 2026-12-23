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
// job; the read fails with EIO instead, which consoleLoop expects. Only
// the console's reads: the wizard should still wait for its answers.
func ignoreBackgroundTerminalRead() {
	signal.Ignore(syscall.SIGTTIN)
}

// ignoreBackgroundTerminalWrite lets a backgrounded proxy keep writing
// log lines to the terminal instead of being suspended, which happens
// (SIGTTOU) when the terminal is set to "stty tostop".
func ignoreBackgroundTerminalWrite() {
	signal.Ignore(syscall.SIGTTOU)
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
