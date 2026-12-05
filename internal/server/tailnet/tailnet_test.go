package tailnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"tailscale.com/envknob"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// freePort returns a port that was free a moment ago on 127.0.0.1.
func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	default:
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
}

// testConfig is a Config for a test Headscale on loopback. Control is plain
// HTTP; DERP is served over TLS with a self-signed certificate on a second
// port through HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR, which clients
// accept. That knob is process-wide, so these tests are not parallel.
func testConfig(t *testing.T, dataDir string) Config {
	t.Helper()
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")))
	port := freePort(t, "tcp")
	return Config{
		ServerURL:  fmt.Sprintf("http://127.0.0.1:%d", port),
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:    dataDir,
		STUNAddr:   fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
	}
}

func startTailnet(t *testing.T, c Config) *Tailnet {
	t.Helper()
	tn, err := Start(context.Background(), c)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { tn.Close() })
	return tn
}

func TestStartAndKey(t *testing.T) {
	tn := startTailnet(t, testConfig(t, t.TempDir()))

	key, err := tn.NodeKey(context.Background(), false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatalf("NodeKey: %v", err)
	}
	if key == "" {
		t.Fatal("NodeKey returned an empty key")
	}

	pak, err := tn.app.GetState().GetPreAuthKey(key)
	if err != nil {
		t.Fatalf("GetPreAuthKey: %v", err)
	}
	if pak.Reusable {
		t.Error("key is reusable, want single use")
	}
	if !slices.Equal(pak.Tags, []string{TagNode}) {
		t.Errorf("key tags %v, want [%s]", pak.Tags, TagNode)
	}
	if pak.User == nil || pak.User.Name != User {
		t.Errorf("key user %v, want %s", pak.User, User)
	}
	if pak.Expiration == nil || time.Until(*pak.Expiration) > 15*time.Minute || time.Until(*pak.Expiration) < 14*time.Minute {
		t.Errorf("key expiry %v, want about 15 minutes from now", pak.Expiration)
	}

	reusable, err := tn.NodeKey(context.Background(), true, []string{TagServer}, time.Hour)
	if err != nil {
		t.Fatalf("NodeKey reusable: %v", err)
	}
	pak, err = tn.app.GetState().GetPreAuthKey(reusable)
	if err != nil {
		t.Fatal(err)
	}
	if !pak.Reusable {
		t.Error("reusable key is single use")
	}

	if _, err := tn.NodeKey(context.Background(), false, []string{"tag:other"}, time.Hour); err == nil {
		t.Error("NodeKey accepted a tag the policy does not own")
	}
}

func TestPolicyAllowsOnly6443(t *testing.T) {
	var pol struct {
		TagOwners map[string][]string `json:"tagOwners"`
		ACLs      []struct {
			Action string   `json:"action"`
			Src    []string `json:"src"`
			Dst    []string `json:"dst"`
		} `json:"acls"`
		Grants []json.RawMessage `json:"grants"`
	}
	if err := json.Unmarshal(Policy(), &pol); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	if len(pol.ACLs) != 1 {
		t.Fatalf("policy has %d rules, want 1", len(pol.ACLs))
	}
	if len(pol.Grants) != 0 {
		t.Fatalf("policy has %d grants, want none", len(pol.Grants))
	}
	r := pol.ACLs[0]
	if r.Action != "accept" {
		t.Errorf("action %q, want accept", r.Action)
	}
	if !slices.Equal(r.Src, []string{"tag:scav-node"}) {
		t.Errorf("src %v, want [tag:scav-node]", r.Src)
	}
	if !slices.Equal(r.Dst, []string{"tag:scav-server:6443"}) {
		t.Errorf("dst %v, want [tag:scav-server:6443]", r.Dst)
	}
	for _, tag := range []string{"tag:scav-node", "tag:scav-server"} {
		if !slices.Equal(pol.TagOwners[tag], []string{"scav@"}) {
			t.Errorf("owners of %s: %v, want [scav@]", tag, pol.TagOwners[tag])
		}
	}
	if len(pol.TagOwners) != 2 {
		t.Errorf("policy owns %d tags, want 2", len(pol.TagOwners))
	}
	if _, err := config.CheckPolicyData(Policy()); err != nil {
		t.Errorf("Headscale refuses the policy: %v", err)
	}
}

func TestRestartKeepsState(t *testing.T) {
	dir := t.TempDir()
	c := testConfig(t, dir)

	tn, err := Start(context.Background(), c)
	if err != nil {
		t.Fatalf("first Start: %v", err)
	}
	key, err := tn.NodeKey(context.Background(), false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		tn.Close()
		t.Fatalf("NodeKey: %v", err)
	}
	if err := tn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	tn = startTailnet(t, c)

	// The key minted before the restart joins a node.
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), "agent"),
		Hostname:   "agent-1",
		ControlURL: c.ServerURL,
		AuthKey:    key,
		Ephemeral:  false,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatalf("join with a key minted before the restart: %v", err)
	}

	var found bool
	for _, nv := range tn.app.GetState().ListNodes().All() {
		if nv.Hostname() == "agent-1" {
			found = true
			if !nv.HasTag(TagNode) {
				t.Errorf("joined node tags %v, want %s", nv.Tags().AsSlice(), TagNode)
			}
		}
	}
	if !found {
		t.Fatal("joined node not in Headscale")
	}

	if err := tn.ExpireNode(context.Background(), "agent-1"); err != nil {
		t.Fatalf("ExpireNode: %v", err)
	}
	for _, nv := range tn.app.GetState().ListNodes().All() {
		if nv.Hostname() == "agent-1" && !nv.IsExpired() {
			t.Error("node not expired")
		}
	}

	err = tn.ExpireNode(context.Background(), "no-such-host")
	if !errors.Is(err, ErrNodeNotFound) {
		t.Errorf("ExpireNode of an unknown host: %v, want ErrNodeNotFound", err)
	}
	if err != nil && !strings.Contains(err.Error(), "no-such-host") {
		t.Errorf("error %q does not name the host", err)
	}
}

// TestStartWithTLS serves control over HTTPS from certificate files, as
// production does.
func TestStartWithTLS(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := selfSigned(t, dir)
	port := freePort(t, "tcp")
	c := Config{
		ServerURL:   fmt.Sprintf("https://127.0.0.1:%d", port),
		ListenAddr:  fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:     filepath.Join(dir, "hs"),
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		STUNAddr:    fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
	}
	startTailnet(t, c)

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	resp, err := client.Get(c.ServerURL + "/health")
	if err != nil {
		t.Fatalf("GET /health over TLS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health: %s", resp.Status)
	}
}

// selfSigned writes a certificate for 127.0.0.1 and its key into dir.
func selfSigned(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}
