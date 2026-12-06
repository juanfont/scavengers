package tailnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	servertailnet "github.com/juanfont/scavengers/internal/server/tailnet"
	"tailscale.com/envknob"
)

func TestAuthKeyOnlyBeforeFirstUp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tailnet")

	// No state: the key is used, and the dir is made 0700.
	key, err := prepare(dir, "scav-m1-1", "tskey-1")
	if err != nil || key != "tskey-1" {
		t.Fatalf("fresh: key %q, err %v", key, err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir: %v %v", fi.Mode(), err)
	}

	// State from a start that never came up: still the key.
	if err := os.WriteFile(filepath.Join(dir, "tailscaled.state"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if key, _ := prepare(dir, "scav-m1-1", "tskey-1"); key != "tskey-1" {
		t.Fatalf("never up: key %q", key)
	}

	// Up once: no key from then on, and the state stays.
	if err := markUp(dir, "scav-m1-1"); err != nil {
		t.Fatal(err)
	}
	if key, _ := prepare(dir, "scav-m1-1", "tskey-1"); key != "" {
		t.Fatalf("after up: key %q, want none", key)
	}
	if _, err := os.Stat(filepath.Join(dir, "tailscaled.state")); err != nil {
		t.Fatalf("state gone: %v", err)
	}

	// Another incarnation: the old state goes and the new key is used.
	if key, _ := prepare(dir, "scav-m1-2", "tskey-2"); key != "tskey-2" {
		t.Fatalf("new incarnation: key %q", key)
	}
	if _, err := os.Stat(filepath.Join(dir, "tailscaled.state")); !os.IsNotExist(err) {
		t.Fatalf("old state still there: %v", err)
	}
}

func freeUDP(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func freeTCP(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestNodeForwardsToServer joins an agent node to an embedded Headscale with
// a key, forwards through it to an echo server behind the server's node,
// then starts it again from saved state with a key that no longer works.
func TestNodeForwardsToServer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Headscale")
	}
	// DERP over TLS with a self-signed certificate, as in the server's tests.
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR", fmt.Sprintf("127.0.0.1:%d", freeTCP(t)))
	port := freeTCP(t)
	cfg := servertailnet.Config{
		ServerURL:      fmt.Sprintf("http://127.0.0.1:%d", port),
		ListenAddr:     fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:        t.TempDir(),
		STUNAddr:       fmt.Sprintf("127.0.0.1:%d", freeUDP(t)),
		ServerNodePort: freeUDP(t),
	}
	tn, err := servertailnet.Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ip, err := tn.ServeAPI(ctx, echo(t))
	if err != nil {
		t.Fatal(err)
	}
	key, err := tn.NodeKey(ctx, false, []string{servertailnet.TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "tailnet")
	ncfg := Config{
		Dir:        dir,
		Hostname:   "scav-m1-1",
		ControlURL: cfg.ServerURL,
		AuthKey:    key,
		Port:       freeUDP(t),
		Logf:       t.Logf,
	}
	target := net.JoinHostPort(ip.String(), "6443")
	through := func(n *Node) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		fctx, fcancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- (&Forwarder{Dial: n.Dial, Target: target, Logf: t.Logf}).Serve(fctx, l) }()
		defer func() {
			fcancel()
			<-done
		}()
		start := time.Now()
		// The forwarder's own retries cover the node coming up.
		if err := pingWithin(t, l.Addr().String(), 45*time.Second); err != nil {
			t.Fatalf("through the tailnet: %v", err)
		}
		t.Logf("echo through the tailnet after %s", time.Since(start).Round(time.Millisecond))
	}

	n := Start(context.Background(), ncfg)
	through(n)
	if err := n.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// From saved state the key is not sent, so a used one does no harm.
	n = Start(context.Background(), ncfg)
	defer n.Close()
	through(n)
}
