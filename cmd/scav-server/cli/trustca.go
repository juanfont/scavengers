package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// systemBundles are the files Go's crypto/x509 reads for system roots on
// Linux, in its order.
var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// trustTailnetCA points SSL_CERT_FILE at a bundle of the system roots plus
// caFile, so the server's own tailnet node accepts a certificate from a
// private CA. Go reads SSL_CERT_FILE instead of the system bundle, which is
// why the bundle is rebuilt here. It must run before anything verifies TLS,
// as Go loads system roots once. An empty caFile changes nothing.
func trustTailnetCA(caFile, dataDir string) error {
	if caFile == "" {
		return nil
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("tailnet.ca_file: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(ca) {
		return fmt.Errorf("tailnet.ca_file %s holds no PEM certificate", caFile)
	}

	// An SSL_CERT_FILE the operator already set stands in for the system
	// bundle, as it does for Go.
	base := systemBundleBytes()
	if env := os.Getenv("SSL_CERT_FILE"); env != "" {
		b, err := os.ReadFile(env)
		if err != nil {
			return fmt.Errorf("SSL_CERT_FILE: %w", err)
		}
		base = b
	}

	var out bytes.Buffer
	out.Write(base)
	if out.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
		out.WriteByte('\n')
	}
	out.Write(ca)
	if !bytes.HasSuffix(ca, []byte("\n")) {
		out.WriteByte('\n')
	}

	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("data_dir: %w", err)
	}
	path := filepath.Join(dataDir, "ca-bundle.pem")
	if err := writeFileAtomic(path, out.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Setenv("SSL_CERT_FILE", path)
}

// systemBundleBytes returns the first system bundle that holds a
// certificate, nil when the host has none.
func systemBundleBytes() []byte {
	for _, f := range systemBundles {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if blk, _ := pem.Decode(b); blk != nil {
			return b
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ca-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.Join(errors.New("write ca bundle"), err)
	}
	return nil
}
