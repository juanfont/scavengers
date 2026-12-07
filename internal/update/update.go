// Package update checks a release's signature and puts a new binary in place
// of a running one.
//
// A release is signed with ML-DSA-87 over the file's bytes, with the context
// Context. The signature is the raw 4627 bytes, base64, in <file>.sig.
//
// Apply is written here rather than taken from a library: the one checked,
// creativeprojects/go-selfupdate/update, moves the old file away before the
// new one is in place and never fsyncs.
package update

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Context is the ML-DSA context of every release signature.
const Context = "scav-release-v1"

var params = mldsa.MLDSA87()

// ErrBadSignature is any signature that does not verify.
var ErrBadSignature = errors.New("release signature not valid")

// Verify checks that sig is pub's ML-DSA-87 signature of data.
func Verify(pub *mldsa.PublicKey, data, sig []byte) error {
	if pub == nil || pub.Parameters() != params || len(sig) != params.SignatureSize() {
		return ErrBadSignature
	}
	if mldsa.Verify(pub, data, sig, &mldsa.Options{Context: Context}) != nil {
		return ErrBadSignature
	}
	return nil
}

// ParsePublicKey reads a release public key: the 2592 byte ML-DSA-87
// encoding, base64, with surrounding space ignored.
func ParsePublicKey(b []byte) (*mldsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil {
		return nil, fmt.Errorf("release key is not base64: %w", err)
	}
	if len(raw) != params.PublicKeySize() {
		return nil, fmt.Errorf("release key has %d bytes, an ML-DSA-87 key has %d", len(raw), params.PublicKeySize())
	}
	return mldsa.NewPublicKey(params, raw)
}

// ParseSignature reads a .sig file: the raw signature, base64, with
// surrounding space ignored.
func ParseSignature(b []byte) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil {
		return nil, fmt.Errorf("signature is not base64: %w", err)
	}
	if len(sig) != params.SignatureSize() {
		return nil, fmt.Errorf("signature has %d bytes, an ML-DSA-87 signature has %d", len(sig), params.SignatureSize())
	}
	return sig, nil
}

// syncFile is (*os.File).Sync. Tests replace it.
var syncFile = (*os.File).Sync

// Apply replaces exe with data, mode 0755. The file exe held stays as
// exe.old until DropOld. data is written to a temp file next to exe and
// fsynced, exe.old is linked to the current file, then the temp file is
// renamed over exe and the directory fsynced. exe is never missing, and on
// any error it is the file it was.
func Apply(exe string, data []byte) error {
	dir, base := filepath.Split(exe)
	if dir == "" {
		dir = "."
	}
	tmp := filepath.Join(dir, "."+base+".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNew(tmp, data); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("writing %s: %w", tmp, err)
	}
	if err := keepOld(exe); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("keeping %s.old: %w", exe, err)
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	// The create mode is masked by the umask.
	if err := f.Chmod(0o755); err != nil {
		f.Close()
		return err
	}
	if err := syncFile(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// keepOld hard links exe to exe.old, replacing an earlier exe.old. With no
// exe there is nothing to keep.
func keepOld(exe string) error {
	if _, err := os.Lstat(exe); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	old := exe + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Link(exe, old)
}

// Rollback puts exe.old back as exe. It is an error when there is no exe.old.
func Rollback(exe string) error {
	if err := os.Rename(exe+".old", exe); err != nil {
		return err
	}
	return syncDir(filepath.Dir(exe))
}

// DropOld removes exe.old, once the new exe has started well. No exe.old is
// not an error.
func DropOld(exe string) error {
	err := os.Remove(exe + ".old")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(exe))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
