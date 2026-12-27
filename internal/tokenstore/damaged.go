package tokenstore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"runtime/debug"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// ErrDamaged is wrapped by Open's error for a file that is there but is no
// whole token store.
var ErrDamaged = errors.New("the token store is damaged")

func damaged(path string, cause any) error {
	return fmt.Errorf("%w: %s (%v). It was left as it is. Put a copy from a backup in its place. Without one, the placeholders made so far cannot be turned back into values: move the file away yourself, and start a new conversation", ErrDamaged, path, cause)
}

// openFile opens the database at path. A file that is there is read in full
// before anything is written, so a damaged one stays as it is and is never
// taken for a new one.
//
// bbolt maps the file into memory and ends the program, with a Go error or a
// bus error, on some kinds of damage: a file that was cut off, or a page
// that is something else. Both are turned into an error here.
func openFile(path string) (db *bolt.DB, err error) {
	return openFileWith(path, &bolt.Options{Timeout: 5 * time.Second})
}

func openFileWith(path string, options *bolt.Options) (db *bolt.DB, err error) {
	info, statErr := os.Stat(path)
	exists := statErr == nil && info.Mode().IsRegular()
	if exists {
		if cause := cutOff(path); cause != nil {
			return nil, damaged(path, cause)
		}
		old := debug.SetPanicOnFault(true)
		defer debug.SetPanicOnFault(old)
		defer func() {
			if r := recover(); r != nil {
				db, err = nil, damaged(path, r)
			}
		}()
	}
	db, err = bolt.Open(path, 0o600, options)
	if err != nil {
		for _, bad := range []error{bolterrors.ErrInvalid, bolterrors.ErrChecksum, bolterrors.ErrVersionMismatch, io.ErrUnexpectedEOF} {
			if exists && errors.Is(err, bad) {
				return nil, damaged(path, err)
			}
		}
		return nil, fmt.Errorf("open bbolt db: %w", err)
	}
	if exists {
		if err := db.View(readAll); err != nil {
			_ = db.Close() // returning the read error
			return nil, damaged(path, err)
		}
	}
	return db, nil
}

// readAll reads every entry. Every version of this program has made the
// buckets for values and placeholders with the file.
func readAll(tx *bolt.Tx) error {
	for _, name := range [][]byte{bucketRealToToken, bucketTokenToReal, bucketMeta} {
		if tx.Bucket(name) == nil {
			return fmt.Errorf("%s is missing", name)
		}
	}
	return tx.ForEach(func(_ []byte, b *bolt.Bucket) error {
		return b.ForEach(func(k, v []byte) error {
			for _, part := range [][]byte{k, v} {
				if len(part) > 0 {
					_, _ = part[0], part[len(part)-1]
				}
			}
			return nil
		})
	})
}

// cutOff returns what is wrong with the size of the file at path, if
// anything: bbolt's header says how many pages it has.
func cutOff(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return nil // bolt.Open reports it
	}
	defer func() { _ = f.Close() }() // read side
	info, err := f.Stat()
	if err != nil {
		return nil
	}
	if info.Size() == 0 {
		return errors.New("it is empty")
	}
	var want, newest uint64
	at := int64(0)
	for range 2 { // two headers, written in turn: the newer whole one counts
		var b [80]byte
		if _, err := f.ReadAt(b[:], at); err != nil {
			break
		}
		field := func(i int) uint64 { return binary.NativeEndian.Uint64(b[i:]) }
		sum := fnv.New64a()
		_, _ = sum.Write(b[16:72])
		pageSize := uint64(binary.NativeEndian.Uint32(b[24:]))
		if binary.NativeEndian.Uint32(b[16:]) == 0xED0CDAED && sum.Sum64() == field(72) && pageSize >= 512 && pageSize <= 1<<20 {
			if tx := field(64); tx >= newest {
				newest, want = tx, field(56)*pageSize
			}
			at = int64(pageSize)
		} else {
			at = int64(os.Getpagesize())
		}
	}
	if size := uint64(info.Size()); size < want {
		return fmt.Errorf("it is cut off: %d bytes of at least %d", size, want)
	}
	return nil
}
