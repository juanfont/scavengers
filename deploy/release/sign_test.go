package release_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/update"
)

// run starts sign.go as CI does, with the seed in SCAV_RELEASE_KEY.
func run(t *testing.T, seed string, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"run", "sign.go"}, args...)...)
	cmd.Env = append(os.Environ(), "SCAV_RELEASE_KEY="+seed)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("sign.go %v: %v\n%s", args, err, errb.String())
	}
	return out.String()
}

func TestSignVerifyRoundTrip(t *testing.T) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.StdEncoding.EncodeToString(k.Bytes())
	file := filepath.Join(t.TempDir(), "scav")
	data := []byte("scav release bytes")
	if err := os.WriteFile(file, data, 0o755); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		t.Fatal(err)
	}
	run(t, seed, abs)

	raw, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := update.ParseSignature(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := update.Verify(k.PublicKey(), data, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := update.Verify(k.PublicKey(), append(data, 'x'), sig); err == nil {
		t.Fatal("a changed file verified")
	}
}

func TestSignWithoutKeyFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(file, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "sign.go", file)
	cmd.Env = append(os.Environ(), "SCAV_RELEASE_KEY=")
	if err := cmd.Run(); err == nil {
		t.Fatal("signed without a key")
	}
	if _, err := os.Stat(file + ".sig"); err == nil {
		t.Fatal("wrote a signature without a key")
	}
}

func TestVerifyChecksAgainstPub(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "release.pub")
	seed := strings.TrimSpace(run(t, "", "-genkey", "-pub", pub))
	file := filepath.Join(dir, "scav")
	if err := os.WriteFile(file, []byte("bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	run(t, seed, file)
	run(t, "", "-verify", "-pub", pub, file)

	other := filepath.Join(dir, "other.pub")
	run(t, "", "-genkey", "-pub", other)
	cmd := exec.Command("go", "run", "sign.go", "-verify", "-pub", other, file)
	if err := cmd.Run(); err == nil {
		t.Fatal("verified against a different key")
	}
}

func TestGenkeyPrintsSeedAndWritesPub(t *testing.T) {
	dir := t.TempDir()
	out := run(t, "", "-genkey", "-pub", filepath.Join(dir, "release.pub"))
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed output %q: %v", out, err)
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "release.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := update.ParsePublicKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.Bytes(), k.PublicKey().Bytes()) {
		t.Fatal("release.pub is not the seed's public key")
	}
}
