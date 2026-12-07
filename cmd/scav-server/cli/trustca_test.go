package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCAPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestServeTrustsTailnetCA(t *testing.T) {
	dir := t.TempDir()
	sys := testCAPEM(t, "system root")
	ca := testCAPEM(t, "private ca")
	sysFile, caFile := filepath.Join(dir, "sys.pem"), filepath.Join(dir, "ca.pem")
	os.WriteFile(sysFile, sys, 0o644)
	os.WriteFile(caFile, ca, 0o644)
	old := systemBundles
	systemBundles = []string{filepath.Join(dir, "missing.pem"), sysFile}
	t.Cleanup(func() { systemBundles = old })
	t.Setenv("SSL_CERT_FILE", "")
	os.Unsetenv("SSL_CERT_FILE")

	data := filepath.Join(dir, "data")
	if err := trustTailnetCA(caFile, data); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("SSL_CERT_FILE")
	if path != filepath.Join(data, "ca-bundle.pem") {
		t.Fatalf("SSL_CERT_FILE = %q", path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(got)
	want := x509.NewCertPool()
	want.AppendCertsFromPEM(sys)
	want.AppendCertsFromPEM(ca)
	if !pool.Equal(want) {
		t.Fatalf("bundle does not hold the system root and the CA:\n%s", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestTrustTailnetCAEnvBundleReplacesSystem(t *testing.T) {
	dir := t.TempDir()
	envPEM, ca := testCAPEM(t, "env root"), testCAPEM(t, "private ca")
	envFile, caFile := filepath.Join(dir, "env.pem"), filepath.Join(dir, "ca.pem")
	os.WriteFile(envFile, envPEM, 0o644)
	os.WriteFile(caFile, ca, 0o644)
	t.Setenv("SSL_CERT_FILE", envFile)
	if err := trustTailnetCA(caFile, dir); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "ca-bundle.pem"))
	if !strings.Contains(string(got), string(envPEM)) || !strings.Contains(string(got), string(ca)) {
		t.Fatal("bundle misses the env bundle or the CA")
	}
}

func TestTrustTailnetCAErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SSL_CERT_FILE", "")
	if err := trustTailnetCA(filepath.Join(dir, "nope.pem"), dir); err == nil {
		t.Fatal("unreadable ca_file accepted")
	}
	junk := filepath.Join(dir, "junk.pem")
	os.WriteFile(junk, []byte("not a cert"), 0o644)
	if err := trustTailnetCA(junk, dir); err == nil || !strings.Contains(err.Error(), "no PEM certificate") {
		t.Fatalf("err = %v", err)
	}
	if err := trustTailnetCA("", dir); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SSL_CERT_FILE") != "" {
		t.Fatal("empty ca_file changed the environment")
	}
}
