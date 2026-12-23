//go:build !windows

package rules

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) (held bool, err error) {
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// unlock removes the file while it is still locked, so that nobody can
// lock it in between; see tryLock.
func unlock(f *os.File, path string) {
	_ = os.Remove(path) // left behind, it is only an unlocked file
	_ = f.Close()       // ends the lock
}
