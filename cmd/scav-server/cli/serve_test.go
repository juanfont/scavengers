package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"tailscale.com/envknob"
)

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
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

// fakeK3s answers k3s token commands without a k3s.
type fakeK3s struct{}

func (fakeK3s) Run(_ context.Context, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "token" && args[1] == "create" {
		return []byte("K100123456789abcdef::abcdef.0123456789abcdef\n"), nil
	}
	return nil, nil
}

// writeConfig writes a serve config on loopback and temp dirs and returns its
// path. Headscale serves plain HTTP through its debug knob.
func writeConfig(t *testing.T) string {
	t.Helper()
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")))
	dir := t.TempDir()
	hs := freePort(t, "tcp")
	yml := fmt.Sprintf(`
listen_addr: "127.0.0.1:%d"
advertise_url: "http://localhost:8080"
classes: [rtx4090-24g]
slots:
  rtx4090-24g: {cpu: "8", memory: 32Gi}
database:
  path: %q
session:
  authentication_key: "0123456789abcdef0123456789abcdef"
  encryption_key: "fedcba9876543210fedcba9876543210"
  cookie_name: "scav_test"
  cookie_expiry: 1h
oidc:
  issuer: %q
  client_id: "id"
  cli_client_id: "cli"
  client_secret: "secret"
tailnet:
  server_url: "http://127.0.0.1:%d"
  listen_addr: "127.0.0.1:%d"
  data_dir: %q
  stun_addr: "127.0.0.1:%d"
  node_port: %d
k3s:
  api_upstream: "127.0.0.1:1"
`, freePort(t, "tcp"), filepath.Join(dir, "scav.db"), fakeIssuer(t), hs, hs,
		filepath.Join(dir, "tailnet"), freePort(t, "udp"), freePort(t, "udp"))
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runCLI runs scav-server with args and returns what it printed.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err = rootCmd.Execute()
	return out.String(), errOut.String(), err
}

func TestServeStartsEverything(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := writeConfig(t)
	if err := types.ReadViperConfig(path, true); err != nil {
		t.Fatal(err)
	}
	cfg, err := types.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	app, err := server.NewWithDeps(cfg, server.Deps{K3s: fakeK3s{}, Kube: fake.NewClientset(),
		Dynamic: dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	select {
	case <-app.Ready():
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	case <-time.After(120 * time.Second):
		t.Fatal("not ready after 120s")
	}
	base := "http://" + cfg.ListenAddr

	resp, err := http.Get(base + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health %d", resp.StatusCode)
	}

	stdout, stderr, err := runCLI(t, "machine", "add", "--owner", "owner@example.com", "--class", "rtx4090-24g", "-c", path)
	if err != nil {
		t.Fatalf("machine add: %v", err)
	}
	token := strings.TrimSuffix(stdout, "\n")
	if !regexp.MustCompile(`^scav_[a-z2-7]+$`).MatchString(token) {
		t.Fatalf("machine add printed %q, want only a scav_ token", stdout)
	}
	if !regexp.MustCompile(`^machine [a-z2-7]{8} added for owner@example.com, token valid 15 minutes\n$`).MatchString(stderr) {
		t.Fatalf("machine add said %q on stderr", stderr)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(joinproto.EnrolRequest{Token: token, PublicKey: pub, Hostname: "gpu-box"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/api/enrol", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = joinproto.Sign(priv, http.MethodPost, "/api/enrol", body, time.Now())
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrol %d", resp.StatusCode)
	}
	var er joinproto.EnrolResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatal(err)
	}
	if ip := app.ServerTailnetIP(); !ip.IsValid() || er.ServerTailnetIP != ip.String() {
		t.Fatalf("enrol gave server tailnet IP %q, want %v", er.ServerTailnetIP, ip)
	}
	if !strings.HasPrefix(er.TailnetKey, "hskey-") || er.K3sToken != "K100123456789abcdef::abcdef.0123456789abcdef" {
		t.Fatalf("enrol response %+v", er)
	}

	db, err := database.New(cfg.Database.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var audits int
	if err := db.DB().Get(&audits, `SELECT COUNT(*) FROM audit_log
		WHERE action = 'machine.create' AND json_extract(changes, '$.via') = 'cli'`); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("%d machine.create audit entries from the cli, want 1", audits)
	}
}
