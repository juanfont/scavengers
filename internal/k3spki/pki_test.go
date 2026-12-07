package k3spki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	must(t, err)
	return k
}

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(k)
	must(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, b, 0o600))
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}

// testCA is a CA as k3s lays it out: name.crt, name.key and a name.nochain.crt
// copy with no key next to it.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, tls, name, cn string) testCA {
	t.Helper()
	key := newKey(t, elliptic.P384())
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	write(t, filepath.Join(tls, name+".crt"), certPEM(c))
	write(t, filepath.Join(tls, name+".nochain.crt"), certPEM(c))
	write(t, filepath.Join(tls, name+".key"), keyPEM(t, key))
	return testCA{c, key}
}

// leafTemplate is a leaf like the ones k3s writes.
func leafTemplate(cn string, left time.Duration) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"system:masters"}},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(left),
		DNSNames:     []string{"kubernetes", "kubernetes.default", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.43.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
}

// newLeaf writes path.crt, the leaf followed by its CA as k3s does, and
// path.key.
func newLeaf(t *testing.T, path string, tmpl *x509.Certificate, by testCA, curve elliptic.Curve) *x509.Certificate {
	t.Helper()
	key := newKey(t, curve)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, by.cert, key.Public(), by.key)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	write(t, path+".crt", append(certPEM(c), certPEM(by.cert)...))
	write(t, path+".key", keyPEM(t, key))
	return c
}

func mustCerts(t *testing.T, b []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		must(t, err)
		out = append(out, c)
	}
}

func mustKey(t *testing.T, b []byte) *ecdsa.PrivateKey {
	t.Helper()
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("no PEM key")
	}
	k, err := x509.ParseECPrivateKey(blk.Bytes)
	must(t, err)
	return k
}

// checkReissued checks the leaf at path is P-384, matches its key, is
// signed by by with SHA-384 and has about a year left.
func checkReissued(t *testing.T, path string, by testCA) *x509.Certificate {
	t.Helper()
	cs := mustCerts(t, read(t, path+".crt"))
	if len(cs) != 2 {
		t.Fatalf("%s: %d certificates, want the leaf and its CA", path, len(cs))
	}
	leaf := cs[0]
	if !isP384(leaf.PublicKey) {
		t.Fatalf("%s: key is %T, want P-384", path, leaf.PublicKey)
	}
	if !bytes.Equal(cs[1].Raw, by.cert.Raw) {
		t.Fatalf("%s: chain does not end in its CA", path)
	}
	key := mustKey(t, read(t, path+".key"))
	if !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatalf("%s: key file does not match the certificate", path)
	}
	if err := leaf.CheckSignatureFrom(by.cert); err != nil {
		t.Fatalf("%s: not signed by %s: %v", path, by.cert.Subject, err)
	}
	if leaf.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("%s: signed with %v, want ECDSA with SHA-384", path, leaf.SignatureAlgorithm)
	}
	if !bytes.Equal(leaf.AuthorityKeyId, by.cert.SubjectKeyId) {
		t.Fatalf("%s: authority key id %x, CA's %x", path, leaf.AuthorityKeyId, by.cert.SubjectKeyId)
	}
	left := time.Until(leaf.NotAfter)
	if left < 364*24*time.Hour || left > 366*24*time.Hour {
		t.Fatalf("%s: %v left, want a year", path, left)
	}
	return leaf
}

func TestSeedLeavesExistingKeys(t *testing.T) {
	dir := t.TempDir()
	existing := map[string][]byte{
		"server/tls/server-ca.key": keyPEM(t, newKey(t, elliptic.P256())),
		"server/tls/service.key":   []byte("not a key, but someone's file\n"),
		"agent/client-kubelet.key": keyPEM(t, newKey(t, elliptic.P256())),
	}
	for p, b := range existing {
		write(t, filepath.Join(dir, p), b)
	}
	must(t, SeedServer(dir))
	must(t, SeedAgent(dir))

	for p, b := range existing {
		if got := read(t, filepath.Join(dir, p)); !bytes.Equal(got, b) {
			t.Errorf("%s changed", p)
		}
	}
	seeded := []string{
		"server/tls/client-ca.key",
		"server/tls/request-header-ca.key",
		"server/tls/etcd/peer-ca.key",
		"server/tls/etcd/server-ca.key",
		"agent/serving-kubelet.key",
		"agent/client-kube-proxy.key",
		"agent/client-k3s-controller.key",
	}
	for _, p := range seeded {
		path := filepath.Join(dir, p)
		k := mustKey(t, read(t, path))
		if k.Curve != elliptic.P384() {
			t.Errorf("%s: %s, want P-384", p, k.Curve.Params().Name)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v %v, want 0600", p, st.Mode().Perm(), err)
		}
	}
	// Leaf keys are k3s's to replace and Reissue's to fix, so none is seeded.
	for _, p := range []string{"server/tls/client-admin.key", "server/tls/serving-kube-apiserver.key"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
			t.Errorf("%s seeded", p)
		}
	}

	// The agent half alone seeds only agent keys.
	dir = t.TempDir()
	must(t, SeedAgent(dir))
	if _, err := os.Stat(filepath.Join(dir, "server")); err == nil {
		t.Error("SeedAgent wrote under server")
	}
	if k := mustKey(t, read(t, filepath.Join(dir, "agent/client-kubelet.key"))); k.Curve != elliptic.P384() {
		t.Error("agent key not P-384")
	}
}

// TestSeedServiceCurrentMatches checks service.current.key is the key in
// service.key, as k3s writes it.
func TestSeedServiceCurrentMatches(t *testing.T) {
	dir := t.TempDir()
	must(t, SeedServer(dir))
	a := read(t, filepath.Join(dir, "server/tls/service.key"))
	b := read(t, filepath.Join(dir, "server/tls/service.current.key"))
	if !bytes.Equal(a, b) {
		t.Fatal("service.current.key differs from service.key")
	}
}

func TestReissueKeepsSubjectAndSANs(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	server := newCA(t, tls, "server-ca", "k3s-server-ca@1")
	tmpl := leafTemplate("kube-apiserver", 365*24*time.Hour)
	old := newLeaf(t, filepath.Join(tls, "serving-kube-apiserver"), tmpl, server, elliptic.P256())

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 1 {
		t.Fatalf("re-issued %d, want 1", n)
	}
	leaf := checkReissued(t, filepath.Join(tls, "serving-kube-apiserver"), server)
	if !bytes.Equal(leaf.RawSubject, old.RawSubject) {
		t.Errorf("subject %v, want %v", leaf.Subject, old.Subject)
	}
	if fmt.Sprint(leaf.DNSNames) != fmt.Sprint(old.DNSNames) || fmt.Sprint(leaf.IPAddresses) != fmt.Sprint(old.IPAddresses) {
		t.Errorf("SANs %v %v, want %v %v", leaf.DNSNames, leaf.IPAddresses, old.DNSNames, old.IPAddresses)
	}
	if leaf.KeyUsage != old.KeyUsage || fmt.Sprint(leaf.ExtKeyUsage) != fmt.Sprint(old.ExtKeyUsage) {
		t.Errorf("usages %v %v, want %v %v", leaf.KeyUsage, leaf.ExtKeyUsage, old.KeyUsage, old.ExtKeyUsage)
	}
	if leaf.IsCA {
		t.Error("leaf became a CA")
	}
	if bytes.Equal(leaf.SubjectKeyId, old.SubjectKeyId) && len(old.SubjectKeyId) > 0 {
		t.Error("subject key id is the old key's")
	}
	// The CA is left alone.
	if cs := mustCerts(t, read(t, filepath.Join(tls, "server-ca.crt"))); !bytes.Equal(cs[0].Raw, server.cert.Raw) {
		t.Error("CA changed")
	}
}

// TestReissueSkipsLoopback checks the kube-apiserver's own loopback
// certificate, which it makes afresh at every start, is left alone.
func TestReissueSkipsLoopback(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	server := newCA(t, tls, "server-ca", "k3s-server-ca@1")
	p := filepath.Join(tls, "temporary-certs", "apiserver-loopback-client__")
	newLeaf(t, p, leafTemplate("apiserver-loopback-client@1", 365*24*time.Hour), server, elliptic.P256())
	before := read(t, p+".crt")
	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 0 || !bytes.Equal(read(t, p+".crt"), before) {
		t.Fatalf("re-issued %d, loopback certificate touched", n)
	}
}

func TestReissueSkipsP384WithTimeLeft(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	client := newCA(t, tls, "client-ca", "k3s-client-ca@1")
	p := filepath.Join(tls, "client-admin")
	newLeaf(t, p, leafTemplate("system:admin", 200*24*time.Hour), client, elliptic.P384())
	crt, key := read(t, p+".crt"), read(t, p+".key")

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 0 {
		t.Fatalf("re-issued %d, want 0", n)
	}
	if !bytes.Equal(read(t, p+".crt"), crt) || !bytes.Equal(read(t, p+".key"), key) {
		t.Fatal("files changed")
	}
}

func TestReissueRenewsUnder150Days(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	client := newCA(t, tls, "client-ca", "k3s-client-ca@1")
	p := filepath.Join(tls, "client-admin")
	old := newLeaf(t, p, leafTemplate("system:admin", 149*24*time.Hour), client, elliptic.P384())

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 1 {
		t.Fatalf("re-issued %d, want 1", n)
	}
	leaf := checkReissued(t, p, client)
	if old.PublicKey.(*ecdsa.PublicKey).Equal(leaf.PublicKey) {
		t.Error("key not replaced")
	}
	n, err = Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 0 {
		t.Fatalf("second run re-issued %d, want 0", n)
	}
}

// TestReissueFixesMismatchedKey checks a leaf whose key file is not its key,
// as a crash between the two renames would leave, is re-issued.
func TestReissueFixesMismatchedKey(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	client := newCA(t, tls, "client-ca", "k3s-client-ca@1")
	p := filepath.Join(tls, "client-admin")
	newLeaf(t, p, leafTemplate("system:admin", 300*24*time.Hour), client, elliptic.P384())
	write(t, p+".key", keyPEM(t, newKey(t, elliptic.P384())))

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 1 {
		t.Fatalf("re-issued %d, want 1", n)
	}
	checkReissued(t, p, client)
}

func TestReissueSignsWithTheRightCA(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	// Both CAs have a .nochain copy with no key, and the etcd CA has the
	// same subject as the server CA, as no real CA does, so only the
	// signature tells them apart.
	client := newCA(t, tls, "client-ca", "k3s-client-ca@1")
	server := newCA(t, tls, "server-ca", "k3s-server-ca@1")
	etcd := newCA(t, filepath.Join(tls, "etcd"), "server-ca", "k3s-server-ca@1")
	leaves := map[string]testCA{
		"client-admin":           client,
		"serving-kube-apiserver": server,
		"etcd/server-client":     etcd,
	}
	for name, by := range leaves {
		newLeaf(t, filepath.Join(tls, name), leafTemplate(name, 365*24*time.Hour), by, elliptic.P256())
	}

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != len(leaves) {
		t.Fatalf("re-issued %d, want %d", n, len(leaves))
	}
	for name, by := range leaves {
		checkReissued(t, filepath.Join(tls, name), by)
	}
}

// TestReissueRefusesUnknownIssuer checks a leaf whose CA is not there is an
// error, not a P-256 certificate left in place.
func TestReissueRefusesUnknownIssuer(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	other := newCA(t, t.TempDir(), "other-ca", "elsewhere")
	newCA(t, tls, "server-ca", "k3s-server-ca@1")
	newLeaf(t, filepath.Join(tls, "client-admin"), leafTemplate("system:admin", 365*24*time.Hour), other, elliptic.P256())
	if _, err := Reissue(dir, 150*24*time.Hour); err == nil {
		t.Fatal("no error for a leaf with no CA")
	}
}

// dynamicCert writes a dynamic-cert.json as dynamiclistener does.
func dynamicCert(t *testing.T, path string, leaf *x509.Certificate, key *ecdsa.PrivateKey, by testCA) {
	t.Helper()
	sum := sha1.Sum(leaf.Raw)
	secret := map[string]any{
		"kind":       "Secret",
		"apiVersion": "v1",
		"metadata": map[string]any{
			"name":      "k3s-serving",
			"namespace": "kube-system",
			"annotations": map[string]string{
				"listener.cattle.io/cn-10.43.0.1": "10.43.0.1",
				"listener.cattle.io/fingerprint":  fmt.Sprintf("SHA1=%X", sum),
			},
		},
		"data": map[string][]byte{
			"tls.crt": append(certPEM(leaf), certPEM(by.cert)...),
			"tls.key": keyPEM(t, key),
		},
		"type": "kubernetes.io/tls",
	}
	b, err := json.Marshal(secret)
	must(t, err)
	write(t, path, b)
}

func TestReissueDynamicCert(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	server := newCA(t, tls, "server-ca", "k3s-server-ca@1")
	key := newKey(t, elliptic.P256())
	tmpl := leafTemplate("k3s", 365*24*time.Hour)
	tmpl.Subject = pkix.Name{CommonName: "k3s", Organization: []string{"k3s"}}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, server.cert, key.Public(), server.key)
	must(t, err)
	old, err := x509.ParseCertificate(der)
	must(t, err)
	path := filepath.Join(tls, "dynamic-cert.json")
	dynamicCert(t, path, old, key, server)

	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != 1 {
		t.Fatalf("re-issued %d, want 1", n)
	}
	var got struct {
		Kind     string
		Metadata struct {
			Name        string
			Annotations map[string]string
		}
		Data map[string][]byte
		Type string
	}
	must(t, json.Unmarshal(read(t, path), &got))
	if got.Kind != "Secret" || got.Metadata.Name != "k3s-serving" || got.Type != "kubernetes.io/tls" ||
		got.Metadata.Annotations["listener.cattle.io/cn-10.43.0.1"] != "10.43.0.1" {
		t.Fatalf("secret fields lost: %+v", got)
	}
	cs := mustCerts(t, got.Data["tls.crt"])
	leaf := cs[0]
	if !isP384(leaf.PublicKey) || len(cs) != 2 || !bytes.Equal(cs[1].Raw, server.cert.Raw) {
		t.Fatalf("tls.crt: key %T, %d certificates", leaf.PublicKey, len(cs))
	}
	if !mustKey(t, got.Data["tls.key"]).PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("tls.key does not match tls.crt")
	}
	if err := leaf.CheckSignatureFrom(server.cert); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leaf.RawSubject, old.RawSubject) || fmt.Sprint(leaf.IPAddresses) != fmt.Sprint(old.IPAddresses) {
		t.Fatal("subject or SANs changed")
	}
	sum := sha1.Sum(leaf.Raw)
	if want := fmt.Sprintf("SHA1=%X", sum); got.Metadata.Annotations["listener.cattle.io/fingerprint"] != want {
		t.Fatalf("fingerprint %q, want %q", got.Metadata.Annotations["listener.cattle.io/fingerprint"], want)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode().Perm(), err)
	}
}

// TestReissueReplacesSigningKeys checks the keys k3s signs agent
// certificates with when an agent sends no CSR, which k3s makes afresh at
// its first start, end up P-384.
func TestReissueReplacesSigningKeys(t *testing.T) {
	dir := t.TempDir()
	tls := filepath.Join(dir, "server/tls")
	for _, name := range signingKeys {
		write(t, filepath.Join(tls, name), keyPEM(t, newKey(t, elliptic.P256())))
	}
	n, err := Reissue(dir, 150*24*time.Hour)
	must(t, err)
	if n != len(signingKeys) {
		t.Fatalf("replaced %d, want %d", n, len(signingKeys))
	}
	for _, name := range signingKeys {
		if k := mustKey(t, read(t, filepath.Join(tls, name))); k.Curve != elliptic.P384() {
			t.Errorf("%s: %s", name, k.Curve.Params().Name)
		}
	}
	if n, _ := Reissue(dir, 150*24*time.Hour); n != 0 {
		t.Fatalf("second run replaced %d", n)
	}
}

func TestReissueNoTLSDir(t *testing.T) {
	n, err := Reissue(t.TempDir(), 150*24*time.Hour)
	if n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
}
