// Package extract puts embedded binaries on disk and checks them.
package extract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/juanfont/scavengers/deploy/bundle"
)

const mode = 0o755

// Tests replace these to exercise the root ownership check.
var (
	geteuid = os.Geteuid
	ownerOf = func(st os.FileInfo) (uint32, bool) {
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return sys.Uid, true
	}
)

// checkOwner requires uid 0 on path when the process runs as root.
func checkOwner(path string) error {
	if geteuid() != 0 {
		return nil
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if uid, ok := ownerOf(st); !ok || uid != 0 {
		return fmt.Errorf("%s is not owned by root", path)
	}
	return nil
}

// Install writes dir/<f.Version>/<f.Name> if it is absent and returns the
// path. The file's SHA-256 is checked on every call. A file that does not
// match, or does not have mode 0755, is an error and is never rewritten.
// Files are owned by whoever runs the process, which is root in production.
func Install(dir string, f bundle.File) (string, error) {
	if err := safeElem(f.Name); err != nil {
		return "", fmt.Errorf("file name: %w", err)
	}
	if err := safeElem(f.Version); err != nil {
		return "", fmt.Errorf("version: %w", err)
	}
	if got := sum(f.Data); got != f.SHA256 {
		return "", fmt.Errorf("%s: embedded data has sha256 %s, pin is %s", f.Name, got, f.SHA256)
	}
	vdir := filepath.Join(dir, f.Version)
	path := filepath.Join(vdir, f.Name)

	if err := os.MkdirAll(vdir, mode); err != nil {
		return "", err
	}
	// MkdirAll applies the umask, so set the mode on the version directory.
	if err := os.Chmod(vdir, mode); err != nil {
		return "", err
	}
	// A temp file left by a crash is never trusted.
	tmp := filepath.Join(vdir, tempName(f.Name))
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if _, err := os.Lstat(path); err == nil {
		if err := verify(path, f.SHA256); err != nil {
			return "", err
		}
		return path, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := write(tmp, f.Data); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := syncDir(vdir); err != nil {
		return "", err
	}
	if err := syncDir(dir); err != nil {
		return "", err
	}
	if err := verify(path, f.SHA256); err != nil {
		return "", err
	}
	return path, nil
}

// Prune removes every version directory in dir except those in keep. Entries
// that are not directories are left.
func Prune(dir string, keep ...string) error {
	if len(keep) == 0 {
		return errors.New("keep: no version given")
	}
	for _, k := range keep {
		if err := safeElem(k); err != nil {
			return fmt.Errorf("keep: %w", err)
		}
	}
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		if slices.Contains(keep, e.Name()) || !e.IsDir() {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func tempName(name string) string { return "." + name + ".tmp" }

func safeElem(s string) error {
	if s == "" || s == "." || strings.Contains(s, "..") || strings.ContainsAny(s, `/\`) || strings.ContainsRune(s, 0) {
		return fmt.Errorf("%q is not a plain name", s)
	}
	return nil
}

func write(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	// The create mode is masked by the umask.
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func verify(path, want string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := checkOwner(path); err != nil {
		return err
	}
	if err := checkOwner(filepath.Dir(path)); err != nil {
		return err
	}
	if st.Mode().Perm() != mode {
		return fmt.Errorf("%s has mode %v, want %v", path, st.Mode().Perm(), os.FileMode(mode))
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s has sha256 %s, want %s", path, got, want)
	}
	return nil
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
