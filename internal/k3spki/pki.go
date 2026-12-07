// Package k3spki keeps k3s v1.37.3 on P-384 keys. k3s has no key type
// setting and makes P-256 keys, see spike/certs/FINDINGS.md. It reuses the
// CA keys, the service account key and the agent keys it finds on disk, so
// SeedServer and SeedAgent put P-384 keys there before k3s first starts. It
// writes every server leaf with a new key of its own, so Reissue replaces
// those after it. Nothing here runs k3s certificate rotate, which brings
// P-256 keys back.
package k3spki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultDataDir is k3s's data dir when run as root without --data-dir.
const DefaultDataDir = "/var/lib/rancher/k3s"

// Validity is how long a re-issued certificate lasts.
const Validity = 365 * 24 * time.Hour

// serverKeys are the keys under server/tls that k3s loads when they exist
// and makes otherwise: the CA keys and the service account key, from a
// first start of k3s v1.37.3+k3s1.
var serverKeys = []string{
	"client-ca.key",
	"server-ca.key",
	"request-header-ca.key",
	"etcd/peer-ca.key",
	"etcd/server-ca.key",
	"service.key",
}

// agentKeys are the keys under agent that k3s loads when they exist and
// makes otherwise.
var agentKeys = []string{
	"client-kubelet.key",
	"serving-kubelet.key",
	"client-kube-proxy.key",
	"client-k3s-controller.key",
}

// signingKeys are keys under server/tls with no certificate, which the
// server signs agent certificates for when an agent sends no CSR. k3s makes
// them afresh at its first start whatever is on disk, and keeps them after
// that, so Reissue replaces them instead of the seed.
var signingKeys = []string{
	"client-kubelet.key",
	"serving-kubelet.key",
	"client-kube-proxy.key",
	"client-k3s-controller.key",
}

// SeedServer writes a P-384 key at every CA key path, service.key and
// service.current.key under dataDir/server/tls, and at every agent key path
// for the server's own node, where no file exists.
func SeedServer(dataDir string) error {
	// k3s keeps the server's half to root, as it would make it.
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dataDir, "server"), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	tls := filepath.Join(dataDir, "server", "tls")
	for _, name := range serverKeys {
		if err := seed(filepath.Join(tls, name)); err != nil {
			return err
		}
	}
	// k3s writes service.current.key from service.key at every start.
	current := filepath.Join(tls, "service.current.key")
	if _, err := os.Lstat(current); errors.Is(err, fs.ErrNotExist) {
		b, err := os.ReadFile(filepath.Join(tls, "service.key"))
		if err != nil {
			return err
		}
		if err := writeFile(current, b, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return SeedAgent(dataDir)
}

// SeedAgent writes a P-384 key at every agent key path under dataDir/agent
// where no file exists.
func SeedAgent(dataDir string) error {
	for _, name := range agentKeys {
		if err := seed(filepath.Join(dataDir, "agent", name)); err != nil {
			return err
		}
	}
	return nil
}

// seed writes a new P-384 key at path unless something is there.
func seed(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b, err := newKeyPEM()
	if err != nil {
		return err
	}
	if err := writeFile(path, b, 0o600); err != nil {
		return fmt.Errorf("seeding %s: %w", path, err)
	}
	return nil
}

func generateKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func newKeyPEM() ([]byte, error) {
	_, b, err := generateKey()
	return b, err
}

// Reissue re-issues every non-CA certificate under dataDir/server/tls, and
// the one in server/tls/dynamic-cert.json, when its key is not P-384, its
// key file does not match it, or it has less than minLeft left. The new
// certificate has a new P-384 key, the subject, SANs and usages of the old
// one, a year of validity, and is signed by the CA that signed the old one.
// It also replaces the signing keys that are not P-384. It returns how many
// certificates and keys it replaced. The kube-apiserver's loopback
// certificate in temporary-certs is its own, made at every start, and is
// left alone.
func Reissue(dataDir string, minLeft time.Duration) (int, error) {
	tls := filepath.Join(dataDir, "server", "tls")
	if _, err := os.Stat(tls); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	var crts []string
	err := filepath.WalkDir(tls, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "temporary-certs" {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() && strings.HasSuffix(p, ".crt") {
			crts = append(crts, p)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	cas, err := loadCAs(crts)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	n := 0
	for _, p := range crts {
		chain, err := readCerts(p)
		if err != nil {
			return n, err
		}
		if len(chain) == 0 || chain[0].IsCA {
			continue
		}
		keyPath := strings.TrimSuffix(p, ".crt") + ".key"
		key, _ := readKey(keyPath)
		if !needsReissue(chain[0], key, now, minLeft) {
			continue
		}
		crt, keyPEM, err := reissue(chain, cas, now)
		if err != nil {
			return n, fmt.Errorf("%s: %w", p, err)
		}
		// The key goes first: a crash between the two leaves a certificate
		// that does not match its key, which the next run re-issues.
		if err := writeFile(keyPath, keyPEM, 0o600); err != nil {
			return n, err
		}
		if err := writeFile(p, crt, 0o644); err != nil {
			return n, err
		}
		n++
	}
	done, err := reissueDynamic(filepath.Join(tls, "dynamic-cert.json"), cas, now, minLeft)
	if err != nil {
		return n, err
	}
	if done {
		n++
	}
	for _, name := range signingKeys {
		p := filepath.Join(tls, name)
		key, err := readKey(p)
		if errors.Is(err, fs.ErrNotExist) || isP384(publicKey(key)) {
			continue
		}
		b, err := newKeyPEM()
		if err != nil {
			return n, err
		}
		if err := writeFile(p, b, 0o600); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// ca is a CA certificate with its key.
type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// loadCAs returns the CA certificates among crts that have a key file next
// to them. The .nochain copies k3s keeps have none.
func loadCAs(crts []string) ([]ca, error) {
	var out []ca
	for _, p := range crts {
		chain, err := readCerts(p)
		if err != nil {
			return nil, err
		}
		if len(chain) == 0 || !chain[0].IsCA {
			continue
		}
		key, err := readKey(strings.TrimSuffix(p, ".crt") + ".key")
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !samePublic(key, chain[0].PublicKey) {
			continue
		}
		out = append(out, ca{chain[0], key})
	}
	return out, nil
}

func needsReissue(leaf *x509.Certificate, key crypto.Signer, now time.Time, minLeft time.Duration) bool {
	return !isP384(leaf.PublicKey) || key == nil || !samePublic(key, leaf.PublicKey) || leaf.NotAfter.Sub(now) < minLeft
}

// reissue signs a copy of chain[0] with a new P-384 key, by the CA whose
// signature it carries, and returns the new chain, the CA certificates
// after the leaf as they were, and the key, both PEM.
func reissue(chain []*x509.Certificate, cas []ca, now time.Time) (crt, key []byte, err error) {
	old := chain[0]
	var by *ca
	for i := range cas {
		if old.CheckSignatureFrom(cas[i].cert) == nil {
			by = &cas[i]
			break
		}
	}
	if by == nil {
		return nil, nil, fmt.Errorf("no CA with a key signed it, issuer %s", old.Issuer)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	notBefore := old.NotBefore
	if notBefore.After(now) {
		notBefore = now
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            old.RawSubject,
		NotBefore:             notBefore,
		NotAfter:              now.Add(Validity),
		KeyUsage:              old.KeyUsage,
		ExtKeyUsage:           old.ExtKeyUsage,
		UnknownExtKeyUsage:    old.UnknownExtKeyUsage,
		BasicConstraintsValid: old.BasicConstraintsValid,
		DNSNames:              old.DNSNames,
		EmailAddresses:        old.EmailAddresses,
		IPAddresses:           old.IPAddresses,
		URIs:                  old.URIs,
	}
	k, keyPEM, err := generateKey()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, by.cert, k.Public(), by.key)
	if err != nil {
		return nil, nil, err
	}
	var b bytes.Buffer
	pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, c := range chain[1:] {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes(), keyPEM, nil
}

// fingerprint is dynamiclistener's annotation of the certificate it holds,
// which it compares to see a change.
const fingerprint = "listener.cattle.io/fingerprint"

// reissueDynamic re-issues the certificate in dynamic-cert.json, the
// kube-system/k3s-serving Secret dynamiclistener keeps on disk for 6443,
// when it needs it. Every other field of the Secret stays.
func reissueDynamic(path string, cas []ca, now time.Time, minLeft time.Duration) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	var secret map[string]json.RawMessage
	if err := json.Unmarshal(raw, &secret); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	var data map[string][]byte
	if err := json.Unmarshal(secret["data"], &data); err != nil {
		return false, fmt.Errorf("%s: data: %w", path, err)
	}
	chain, err := parseCerts(data["tls.crt"])
	if err != nil || len(chain) == 0 {
		return false, fmt.Errorf("%s: tls.crt: no certificate %v", path, err)
	}
	key, _ := parseKey(data["tls.key"])
	if !needsReissue(chain[0], key, now, minLeft) {
		return false, nil
	}
	crt, keyPEM, err := reissue(chain, cas, now)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	data["tls.crt"], data["tls.key"] = crt, keyPEM
	if secret["data"], err = json.Marshal(data); err != nil {
		return false, err
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(secret["metadata"], &meta); err != nil {
		return false, fmt.Errorf("%s: metadata: %w", path, err)
	}
	annotations := map[string]string{}
	if a, ok := meta["annotations"]; ok {
		if err := json.Unmarshal(a, &annotations); err != nil {
			return false, fmt.Errorf("%s: annotations: %w", path, err)
		}
	}
	newChain, _ := parseCerts(crt)
	annotations[fingerprint] = fmt.Sprintf("SHA1=%X", sha1.Sum(newChain[0].Raw))
	if meta["annotations"], err = json.Marshal(annotations); err != nil {
		return false, err
	}
	if secret["metadata"], err = json.Marshal(meta); err != nil {
		return false, err
	}
	out, err := json.Marshal(secret)
	if err != nil {
		return false, err
	}
	return true, writeFile(path, append(out, '\n'), 0o600)
}

func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cs, err := parseCerts(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cs, nil
}

func parseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out, nil
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

func readKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := parseKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// parseKey reads the first private key in b: SEC 1, PKCS #1 or PKCS #8.
func parseKey(b []byte) (crypto.Signer, error) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, errors.New("no private key")
		}
		switch blk.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(blk.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, err
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("%T is not a signing key", k)
			}
			return s, nil
		}
	}
}

func publicKey(k crypto.Signer) crypto.PublicKey {
	if k == nil {
		return nil
	}
	return k.Public()
}

func samePublic(k crypto.Signer, pub crypto.PublicKey) bool {
	e, ok := publicKey(k).(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(pub)
}

func isP384(pub crypto.PublicKey) bool {
	k, ok := pub.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P384()
}

// writeFile writes b to path through a temp file next to it, fsync and
// rename, then fsyncs the directory.
func writeFile(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
