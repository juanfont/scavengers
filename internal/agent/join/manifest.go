package join

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Entry kinds in install.json.
const (
	KindFile    = "file"
	KindSymlink = "symlink"
	KindDir     = "dir"
)

// Manifest is install.json: everything join created, in creation order. Paths
// are absolute paths on the machine, never under a test root. leave removes the
// entries newest first.
type Manifest struct {
	Entries []Entry `json:"entries"`
}

// Entry is one thing join created. A file carries the SHA-256 of what join
// wrote, so leave can tell a file someone edited since. A symlink carries its
// target.
type Entry struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

// LoadManifest reads install.json. A missing file returns an error satisfying
// errors.Is(err, os.ErrNotExist); a corrupt one returns a different error.
func LoadManifest(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m *Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("corrupt %s: %w", path, err)
	}
	if m == nil {
		return Manifest{}, fmt.Errorf("corrupt %s: null document", path)
	}
	for _, e := range m.Entries {
		if !filepath.IsAbs(e.Path) || filepath.Clean(e.Path) != e.Path || e.Path == "/" {
			return Manifest{}, fmt.Errorf("corrupt %s: bad path %q", path, e.Path)
		}
		switch e.Kind {
		case KindFile, KindSymlink, KindDir:
		default:
			return Manifest{}, fmt.Errorf("corrupt %s: unknown kind %q", path, e.Kind)
		}
	}
	return *m, nil
}

// Save writes install.json atomically, mode 0600.
func (m Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, b, 0o600)
}

// find returns the index of the entry for path, or -1.
func (m Manifest) find(path string) int {
	for i, e := range m.Entries {
		if e.Path == path {
			return i
		}
	}
	return -1
}

// has reports whether join created path.
func (m Manifest) has(path string) bool { return m.find(path) >= 0 }

// put records e, replacing an earlier entry for the same path in place.
func (m *Manifest) put(e Entry) {
	if i := m.find(e.Path); i >= 0 {
		m.Entries[i] = e
		return
	}
	m.Entries = append(m.Entries, e)
}

// drop forgets path.
func (m *Manifest) drop(path string) {
	if i := m.find(path); i >= 0 {
		m.Entries = append(m.Entries[:i], m.Entries[i+1:]...)
	}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// atomicWrite writes b to a temp file next to path, fsyncs it, sets mode,
// renames it over path and fsyncs the directory. On failure path is untouched
// and the temp file is gone.
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}
