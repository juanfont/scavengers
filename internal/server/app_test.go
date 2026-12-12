package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/server/types"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"tailscale.com/envknob"
)

// fakeK3s answers k3s token commands without a k3s.
type fakeK3s struct{}

func (fakeK3s) Run(_ context.Context, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "token" && args[1] == "create" {
		return []byte("K10" + "0123456789abcdef" + "::abcdef.0123456789abcdef\n"), nil
	}
	return nil, nil
}

// fakeIssuer serves just enough OIDC discovery for the portal to start.
func fakeIssuer(t *testing.T) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
			srv.URL, srv.URL+"/auth", srv.URL+"/token", srv.URL+"/keys")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// testConfig is a serve config on loopback and temp dirs. Headscale serves plain
// HTTP through its debug knob, which is process-wide, so these tests are not
// parallel.
func testConfig(t *testing.T) *types.Config {
	t.Helper()
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")))
	dir := t.TempDir()
	hs := freePort(t, "tcp")
	return &types.Config{
		ListenAddr:       fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")),
		AdvertiseURL:     "http://localhost:8080",
		AdminModeTimeout: 30 * time.Minute,
		TrustedProxies:   []string{"127.0.0.0/8"},
		Session: types.SessionConfig{
			AuthenticationKey: "0123456789abcdef0123456789abcdef",
			EncryptionKey:     "fedcba9876543210fedcba9876543210",
			CookieName:        "scav_test",
			CookieExpiry:      time.Hour,
		},
		Database: types.DatabaseConfig{Path: filepath.Join(dir, "scav.db")},
		OIDC:     types.OIDCConfig{Issuer: fakeIssuer(t), ClientID: "id", ClientSecret: "secret"},
		Tailnet: types.TailnetConfig{
			ServerURL:  fmt.Sprintf("http://127.0.0.1:%d", hs),
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", hs),
			DataDir:    filepath.Join(dir, "tailnet"),
			STUNAddr:   fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
			NodePort:   uint16(freePort(t, "udp")),
		},
		K3s: types.K3sConfig{APIUpstream: "127.0.0.1:1"},
	}
}

// run is an App running in the background. err is Run's result, set before done
// closes.
type run struct {
	app    *App
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// startApp runs an App with fake k3s until the test ends, and returns once every
// component is up.
func startApp(t *testing.T, cfg *types.Config) *run {
	t.Helper()
	a, err := NewWithDeps(cfg, Deps{K3s: fakeK3s{}, Kube: fake.NewClientset(),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &run{app: a, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.err = a.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(30 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	select {
	case <-a.Ready():
	case <-r.done:
		t.Fatalf("Run returned before ready: %v", r.err)
	case <-time.After(120 * time.Second):
		t.Fatal("not ready after 120s")
	}
	return r
}

func TestServeShutsDownCleanly(t *testing.T) {
	cfg := testConfig(t)
	r := startApp(t, cfg)
	a := r.app
	if !a.ServerTailnetIP().Is4() {
		t.Fatalf("server tailnet IP %v", a.ServerTailnetIP())
	}
	resp, err := http.Get("http://" + cfg.ListenAddr + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health %d", resp.StatusCode)
	}

	r.cancel()
	select {
	case <-r.done:
		if r.err != nil {
			t.Fatalf("Run after cancel: %v, want nil", r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if _, err := http.Get("http://" + cfg.ListenAddr + "/api/health"); err == nil {
		t.Fatal("portal still answers after shutdown")
	}
}

// Closing the tailnet stops the server node too, and takes serve down.
func TestServeExitsWhenTailnetCloses(t *testing.T) {
	r := startApp(t, testConfig(t))
	r.app.tailnet.Close()
	select {
	case <-r.done:
		if r.err == nil {
			t.Fatal("Run returned nil after the tailnet closed")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run still running after the tailnet closed")
	}
}

// One component dying takes serve down with an error, so systemd restarts it.
func TestServeExitsWhenHeadscaleDies(t *testing.T) {
	r := startApp(t, testConfig(t))
	r.app.stopHeadscale()
	select {
	case <-r.done:
		if r.err == nil || !strings.HasPrefix(r.err.Error(), "headscale: ") {
			t.Fatalf("Run after Headscale died: %v, want a headscale error", r.err)
		}
		t.Logf("Run: %v", r.err)
	case <-time.After(30 * time.Second):
		t.Fatal("Run still running after Headscale died")
	}
}

// selfSigned writes a self-signed certificate for 127.0.0.1 and returns the
// cert and key paths and a pool trusting it.
func selfSigned(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scav test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

// With portal.tls_cert and portal.tls_key the portal serves HTTPS, which is all
// scav join speaks.
func TestServePortalTLS(t *testing.T) {
	cfg := testConfig(t)
	var pool *x509.CertPool
	cfg.Portal.TLSCert, cfg.Portal.TLSKey, pool = selfSigned(t)
	startApp(t, cfg)

	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := c.Get("https://" + cfg.ListenAddr + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health over HTTPS %d", resp.StatusCode)
	}
	if resp, err := http.Get("http://" + cfg.ListenAddr + "/api/health"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("portal answers plain HTTP with TLS configured")
		}
	}
}

// A certificate that does not load stops serve before it is ready.
func TestServePortalBadCert(t *testing.T) {
	cfg := testConfig(t)
	cfg.Portal.TLSCert = filepath.Join(t.TempDir(), "missing.pem")
	cfg.Portal.TLSKey = cfg.Portal.TLSCert
	a, err := NewWithDeps(cfg, Deps{K3s: fakeK3s{}, Kube: fake.NewClientset(),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "portal TLS") {
			t.Fatalf("Run = %v, want a portal TLS error", err)
		}
	case <-a.Ready():
		t.Fatal("ready with a certificate that does not load")
	case <-time.After(120 * time.Second):
		t.Fatal("Run neither failed nor got ready")
	}
}

// The k3s clients get a controller-sized rate limit. client-go's default of
// 5 requests a second, burst 10, made a quota change wait seconds once the
// controller's steady lists had used the burst.
func TestK3sRestConfigRateLimit(t *testing.T) {
	dir := t.TempDir()
	kc := filepath.Join(dir, "k3s.yaml")
	if err := os.WriteFile(kc, []byte(`apiVersion: v1
kind: Config
clusters: [{name: k, cluster: {server: "https://127.0.0.1:6443"}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: k, user: u}}]
current-context: c
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := k3sRestConfig(kc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.QPS != 50 || cfg.Burst != 100 {
		t.Fatalf("QPS %v burst %d, want 50 and 100", cfg.QPS, cfg.Burst)
	}
}
