package extract

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/deploy/bundle"
)

func testFile(name, version, body string) bundle.File {
	sum := sha256.Sum256([]byte(body))
	return bundle.File{Name: name, Version: version, SHA256: hex.EncodeToString(sum[:]), Data: []byte(body)}
}

func TestInstallWritesOnce(t *testing.T) {
	dir := t.TempDir()
	f := testFile("scav-hook", "v1", "hook bytes")
	p, err := Install(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "v1", "scav-hook"); p != want {
		t.Fatalf("path %s, want %s", p, want)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("file mode %v", st.Mode().Perm())
	}
	ds, _ := os.Stat(filepath.Dir(p))
	if ds.Mode().Perm() != 0o755 {
		t.Fatalf("dir mode %v", ds.Mode().Perm())
	}
	if _, err := Install(dir, f); err != nil {
		t.Fatal(err)
	}
	st2, _ := os.Stat(p)
	if !st2.ModTime().Equal(st.ModTime()) {
		t.Fatal("second install rewrote the file")
	}
}

func TestInstallCatchesTamper(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	p, err := Install(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	b[0] ^= 1
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Install(dir, f)
	if err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("want error naming %s, got %v", p, err)
	}
	after, _ := os.ReadFile(p)
	if string(after) != string(b) {
		t.Fatal("tampered file was rewritten")
	}
}

func TestInstallRefusesWrongMode(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	p, _ := Install(dir, f)
	if err := os.Chmod(p, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(dir, f); err == nil {
		t.Fatal("wrong mode accepted")
	}
}

func TestInstallRefusesBadData(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	f.Data = []byte("other")
	if _, err := Install(dir, f); err == nil {
		t.Fatal("data not matching pin was installed")
	}
	if _, err := os.Stat(filepath.Join(dir, "v1", "k3s")); err == nil {
		t.Fatal("file written")
	}
}

func TestInstallIsAtomic(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	vdir := filepath.Join(dir, "v1")
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(vdir, tempName("k3s"))
	if err := os.WriteFile(leftover, []byte("half"), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := Install(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("leftover temp file remains: %v", err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "k3s bytes" {
		t.Fatalf("content %q", b)
	}
	ents, _ := os.ReadDir(vdir)
	if len(ents) != 1 {
		t.Fatalf("%d entries in version dir", len(ents))
	}
}

func TestInstallRefusesUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	for _, c := range [][2]string{{"k3s", "../x"}, {"k3s", "a/b"}, {"../k3s", "v1"}, {"a/k3s", "v1"}, {"k3s", ".."}, {"..", "v1"}, {"", "v1"}, {"k3s", ""}} {
		if _, err := Install(dir, testFile(c[0], c[1], "x")); err == nil {
			t.Errorf("name %q version %q accepted", c[0], c[1])
		}
	}
}

func TestPruneKeepsOne(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"v1", "v2", "v3"} {
		if _, err := Install(dir, testFile("k3s", v, "x"+v)); err != nil {
			t.Fatal(err)
		}
	}
	stray := filepath.Join(dir, "note")
	if err := os.WriteFile(stray, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Prune(dir, "v2"); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != "note,v2" {
		t.Fatalf("left %v", got)
	}
}

func TestPruneKeepMissing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Prune(dir, "v9"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "v9")); err == nil {
		t.Fatal("keep was created")
	}
	for _, k := range []string{"", "..", "a/b"} {
		if err := Prune(dir, k); err == nil {
			t.Errorf("keep %q accepted", k)
		}
	}
}

func TestPruneMissingDir(t *testing.T) {
	if err := Prune(filepath.Join(t.TempDir(), "none"), "v1"); err != nil {
		t.Fatal(err)
	}
}

func TestInstallReturnsEmptyPathOnError(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	p, _ := Install(dir, f)
	if err := os.WriteFile(p, []byte("evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := Install(dir, f)
	if err == nil || got != "" {
		t.Fatalf("path %q err %v", got, err)
	}
}

func TestInstallChecksOwnerAsRoot(t *testing.T) {
	dir := t.TempDir()
	f := testFile("k3s", "v1", "k3s bytes")
	p, err := Install(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	oldE, oldO := geteuid, ownerOf
	t.Cleanup(func() { geteuid, ownerOf = oldE, oldO })
	geteuid = func() int { return 0 }

	ownerOf = func(os.FileInfo) (uint32, bool) { return 0, true }
	if got, err := Install(dir, f); err != nil || got != p {
		t.Fatalf("root-owned refused: %q %v", got, err)
	}
	ownerOf = func(st os.FileInfo) (uint32, bool) {
		if st.IsDir() {
			return 0, true
		}
		return 1000, true
	}
	if got, err := Install(dir, f); err == nil || got != "" || !strings.Contains(err.Error(), p) {
		t.Fatalf("file owner: %q %v", got, err)
	}
	ownerOf = func(st os.FileInfo) (uint32, bool) {
		if st.IsDir() {
			return 1000, true
		}
		return 0, true
	}
	if got, err := Install(dir, f); err == nil || got != "" || !strings.Contains(err.Error(), filepath.Dir(p)) {
		t.Fatalf("dir owner: %q %v", got, err)
	}
	geteuid = func() int { return 1000 }
	if _, err := Install(dir, f); err != nil {
		t.Fatalf("owner checked when not root: %v", err)
	}
}

func TestPruneKeepsSeveral(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"v1", "v2", "v3", "k1"} {
		if err := os.Mkdir(filepath.Join(dir, v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := Prune(dir, "v3", "k1"); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != "k1,v3" {
		t.Fatalf("left %v", got)
	}
	if err := Prune(dir); err == nil {
		t.Fatal("Prune with nothing to keep removed everything")
	}
	if err := Prune(dir, "v3", ".."); err == nil {
		t.Fatal("a bad keep among good ones was accepted")
	}
}
