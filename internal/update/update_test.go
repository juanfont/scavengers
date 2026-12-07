package update

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/juanfont/scavengers/deploy"
	"github.com/juanfont/scavengers/internal/update/updatetest"
)

func newKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t *testing.T, k *mldsa.PrivateKey, data []byte, context string) []byte {
	t.Helper()
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: context})
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestVerifyRejectsBadSignature(t *testing.T) {
	k := newKey(t)
	data := []byte("a scav binary")
	good := sign(t, k, data, Context)
	if err := Verify(k.PublicKey(), data, good); err != nil {
		t.Fatalf("good signature: %v", err)
	}

	flipped := bytes.Clone(data)
	flipped[0] ^= 1
	cases := map[string]struct {
		pub       *mldsa.PublicKey
		data, sig []byte
	}{
		"another context": {k.PublicKey(), data, sign(t, k, data, "scav-request-v1")},
		"another key":     {newKey(t).PublicKey(), data, good},
		"flipped byte":    {k.PublicKey(), flipped, good},
		"truncated":       {k.PublicKey(), data, good[:len(good)-1]},
		"empty":           {k.PublicKey(), data, nil},
		"no key":          {nil, data, good},
	}
	for name, c := range cases {
		if err := Verify(c.pub, c.data, c.sig); err == nil {
			t.Errorf("%s: verified", name)
		}
	}

	k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	sig65, err := k65.Sign(nil, data, &mldsa.Options{Context: Context})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k65.PublicKey(), data, sig65); err == nil {
		t.Error("an ML-DSA-65 key verified")
	}
}

func TestParseSignature(t *testing.T) {
	k := newKey(t)
	sig := sign(t, k, []byte("x"), Context)
	got, err := ParseSignature([]byte(base64.StdEncoding.EncodeToString(sig) + "\n"))
	if err != nil || !bytes.Equal(got, sig) {
		t.Fatalf("ParseSignature: %v", err)
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(sig[:100])} {
		if _, err := ParseSignature([]byte(bad)); err == nil {
			t.Errorf("ParseSignature(%.20q) accepted", bad)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	k := newKey(t)
	enc := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	pub, err := ParsePublicKey([]byte(enc + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(k.PublicKey()) {
		t.Fatal("parsed key differs")
	}
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	for _, bad := range []string{"", "!!", base64.StdEncoding.EncodeToString(k65.PublicKey().Bytes())} {
		if _, err := ParsePublicKey([]byte(bad)); err == nil {
			t.Errorf("ParsePublicKey(%.20q) accepted", bad)
		}
	}
}

func TestEmbeddedKeyParses(t *testing.T) {
	if _, err := ParsePublicKey(deploy.ReleasePub); err != nil {
		t.Fatalf("deploy/release/release.pub: %v", err)
	}
}

func writeExe(t *testing.T, body string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(exe, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyReplacesAndKeepsOld(t *testing.T) {
	exe := writeExe(t, "old")
	if err := Apply(exe, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, exe); got != "new" {
		t.Fatalf("exe holds %q", got)
	}
	if got := readFile(t, exe+".old"); got != "old" {
		t.Fatalf("exe.old holds %q", got)
	}
	st, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	leftovers(t, filepath.Dir(exe), "scav", "scav.old")

	// A second update keeps the file it replaced.
	if err := Apply(exe, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, exe+".old"); got != "new" {
		t.Fatalf("exe.old holds %q after a second update", got)
	}

	if err := DropOld(exe); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(exe + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("exe.old after DropOld: %v", err)
	}
	if err := DropOld(exe); err != nil {
		t.Fatalf("DropOld with nothing to drop: %v", err)
	}
}

func TestApplyKeepsOldOnFailure(t *testing.T) {
	// exe.old cannot be replaced: a directory with something in it.
	exe := writeExe(t, "old")
	if err := os.MkdirAll(filepath.Join(exe+".old", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Apply(exe, []byte("new")); err == nil {
		t.Fatal("Apply succeeded over a busy exe.old")
	}
	if got := readFile(t, exe); got != "old" {
		t.Fatalf("exe holds %q after a failed update", got)
	}
	leftovers(t, filepath.Dir(exe), "scav", "scav.old")

	// The new file fails to reach the disk.
	exe = writeExe(t, "old")
	syncFile = func(*os.File) error { return errors.New("disk on fire") }
	t.Cleanup(func() { syncFile = (*os.File).Sync })
	if err := Apply(exe, []byte("new")); err == nil {
		t.Fatal("Apply succeeded with a failing fsync")
	}
	if got := readFile(t, exe); got != "old" {
		t.Fatalf("exe holds %q after a failed update", got)
	}
	leftovers(t, filepath.Dir(exe), "scav")
}

func TestRollback(t *testing.T) {
	exe := writeExe(t, "old")
	if err := Apply(exe, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(exe); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, exe); got != "old" {
		t.Fatalf("exe holds %q after a rollback", got)
	}
	leftovers(t, filepath.Dir(exe), "scav")
	if err := Rollback(exe); err == nil {
		t.Fatal("Rollback with no exe.old succeeded")
	}
	if got := readFile(t, exe); got != "old" {
		t.Fatalf("exe holds %q after a second rollback", got)
	}
}

// leftovers fails unless dir holds exactly names.
func leftovers(t *testing.T, dir string, names ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	for _, e := range ents {
		if !want[e.Name()] {
			t.Errorf("left in %s: %s", dir, e.Name())
		}
		delete(want, e.Name())
	}
	for n := range want {
		t.Errorf("missing from %s: %s", dir, n)
	}
}

func TestEmbeddedPlatform(t *testing.T) {
	goos, goarch, err := EmbeddedPlatform(updatetest.Scav(t, "v0.2.0"))
	if err != nil || goos != runtime.GOOS || goarch != runtime.GOARCH {
		t.Fatalf("EmbeddedPlatform = %s/%s, %v, want %s/%s", goos, goarch, err, runtime.GOOS, runtime.GOARCH)
	}
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	goos, goarch, err = EmbeddedPlatform(updatetest.Build(t, updatetest.Options{Version: "v0.2.0", GOOS: "linux", GOARCH: other}))
	if err != nil || goos != "linux" || goarch != other {
		t.Fatalf("EmbeddedPlatform = %s/%s, %v, want linux/%s", goos, goarch, err, other)
	}
	if _, _, err := EmbeddedPlatform([]byte("not a binary")); err == nil {
		t.Fatal("bytes that are no binary gave a platform")
	}
}

func TestEmbeddedVersion(t *testing.T) {
	for _, v := range []string{"v0.2.0", "v1.10.3"} {
		got, err := EmbeddedVersion(updatetest.Scav(t, v))
		if err != nil || got != v {
			t.Fatalf("EmbeddedVersion = %q, %v, want %s", got, err, v)
		}
	}
	if got, err := EmbeddedVersion(updatetest.Scav(t, "")); err == nil {
		t.Fatalf("a build without a version gave %q", got)
	}
	if _, err := EmbeddedVersion([]byte("not a binary")); err == nil {
		t.Fatal("bytes that are no binary gave a version")
	}
}

func TestLdflagVersion(t *testing.T) {
	const pkg = "github.com/juanfont/scavengers/internal/version.Version="
	for flags, want := range map[string]string{
		"-X " + pkg + "v0.1.0":                      "v0.1.0",
		"-s -w -X=" + pkg + "v0.1.0":                "v0.1.0",
		"-X '" + pkg + "v0.1.0'":                    "v0.1.0",
		"-X " + pkg + "v0.1.0 -X " + pkg + "v0.2.0": "v0.2.0",
		"-X main.Version=v0.1.0":                    "",
		"-s -w":                                     "",
	} {
		got, ok := ldflagVersion(flags)
		if got != want || ok != (want != "") {
			t.Errorf("ldflagVersion(%q) = %q, %v, want %q", flags, got, ok, want)
		}
	}
}
