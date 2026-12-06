// Package statelock is the exclusive lock on scav.lock in the state dir. The
// agent holds it for its whole life; scav join and scav leave hold it while
// they run, so none of them run at once.
package statelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Name is the lock file's name in the state dir.
const Name = "scav.lock"

// ErrHeld means another process holds the lock.
var ErrHeld = errors.New("lock held by another process")

// Lock is a held lock.
type Lock struct {
	f *os.File
	// Path is the lock file.
	Path string
	// Created says this call made the lock file.
	Created bool
}

// Acquire takes the lock in dir without waiting. dir must exist. A lock held
// elsewhere returns an error satisfying errors.Is(err, ErrHeld).
func Acquire(dir string) (*Lock, error) {
	path := filepath.Join(dir, Name)
	created := true
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		created = false
		f, err = os.OpenFile(path, os.O_RDWR, 0)
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s: %w", path, ErrHeld)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &Lock{f: f, Path: path, Created: created}, nil
}

// Release drops the lock.
func (l *Lock) Release() { l.f.Close() }
