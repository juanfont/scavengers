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
	"debug/buildinfo"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// versionVar is the variable a release sets with -ldflags -X.
const versionVar = "github.com/juanfont/scavengers/internal/version.Version"

// EmbeddedVersion reads the version a Go binary was built with, from the
// -ldflags -X setting of internal/version.Version in its build info. A
// binary without one is an error, so its version is never taken on trust.
func EmbeddedVersion(data []byte) (string, error) {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("no Go build info: %w", err)
	}
	for _, s := range bi.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		if v, ok := ldflagVersion(s.Value); ok {
			return v, nil
		}
	}
	return "", errors.New("built without a version")
}

// EmbeddedPlatform reads the GOOS and GOARCH a Go binary was built for, from
// its build info.
func EmbeddedPlatform(data []byte) (goos, goarch string, err error) {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return "", "", fmt.Errorf("no Go build info: %w", err)
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS":
			goos = s.Value
		case "GOARCH":
			goarch = s.Value
		}
	}
	if goos == "" || goarch == "" {
		return "", "", errors.New("build info names no GOOS or GOARCH")
	}
	return goos, goarch, nil
}

// ldflagVersion returns the last value -X gives versionVar in flags.
func ldflagVersion(flags string) (string, bool) {
	fields := strings.Fields(flags)
	v, found := "", false
	for i, f := range fields {
		arg := ""
		switch {
		case f == "-X" || f == "--X":
			if i+1 < len(fields) {
				arg = fields[i+1]
			}
		case strings.HasPrefix(f, "-X="):
			arg = f[len("-X="):]
		default:
			continue
		}
		arg = strings.Trim(arg, `'"`)
		if rest, ok := strings.CutPrefix(arg, versionVar+"="); ok && rest != "" {
			v, found = rest, true
		}
	}
	return v, found
}

// syncFile is (*os.File).Sync. Tests replace it.
var syncFile = (*os.File).Sync

// Apply replaces exe with data, mode 0755. The file exe held stays as
// exe.old until DropOld. It is Stage followed by Install.
func Apply(exe string, data []byte) error {
	staged, err := Stage(exe, data)
	if err != nil {
		return err
	}
	return Install(exe, staged)
}

// Stage writes data next to exe, mode 0755, fsynced, and returns its path.
// The new file can be run from there before it replaces exe.
func Stage(exe string, data []byte) (string, error) {
	dir, base := filepath.Split(exe)
	if dir == "" {
		dir = "."
	}
	tmp := filepath.Join(dir, "."+base+".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := writeNew(tmp, data); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("writing %s: %w", tmp, err)
	}
	return tmp, nil
}

// Install puts the file Stage wrote in place of exe. exe.old is linked to
// the current file, then staged is renamed over exe and the directory
// fsynced. exe is never missing, and on any error it is the file it was and
// staged is removed.
func Install(exe, staged string) error {
	if err := keepOld(exe); err != nil {
		os.Remove(staged)
		return fmt.Errorf("keeping %s.old: %w", exe, err)
	}
	if err := os.Rename(staged, exe); err != nil {
		os.Remove(staged)
		return err
	}
	return syncDir(filepath.Dir(exe))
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
