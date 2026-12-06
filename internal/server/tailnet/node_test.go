package tailnet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

func TestServeAPIForwards(t *testing.T) {
	// An upstream that echoes.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	tn := startTailnet(t, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ip, err := tn.ServeAPI(ctx, up.Addr().String())
	if err != nil {
		t.Fatalf("ServeAPI: %v", err)
	}
	if !ip.Is4() {
		t.Fatalf("ip %v, want IPv4", ip)
	}

	key, err := tn.NodeKey(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), "agent"),
		Hostname:   "agent-1",
		ControlURL: cfg.ServerURL,
		AuthKey:    key,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	defer ts.Close()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatalf("agent up: %v", err)
	}

	// Up can return before the node reaches its peers: short attempts.
	var c net.Conn
	for {
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		c, err = ts.Dial(actx, "tcp", net.JoinHostPort(ip.String(), "6443"))
		acancel()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("dial server: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer c.Close()

	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo %q, want ping", buf)
	}
}

// echoUpstream starts an echo upstream and returns its address.
func echoUpstream(t *testing.T) string {
	t.Helper()
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return up.Addr().String()
}

// echoThrough joins an agent node and checks that ip:6443 echoes.
func echoThrough(ctx context.Context, t *testing.T, tn *Tailnet, cfg Config, ip netip.Addr, host string) {
	t.Helper()
	key, err := tn.NodeKey(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), host),
		Hostname:   host,
		ControlURL: cfg.ServerURL,
		AuthKey:    key,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	defer ts.Close()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatalf("agent up: %v", err)
	}
	var c net.Conn
	for {
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		c, err = ts.Dial(actx, "tcp", net.JoinHostPort(ip.String(), "6443"))
		acancel()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("dial server: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q, err %v", buf, err)
	}
}

func TestServeAPIRestartReusesState(t *testing.T) {
	up := echoUpstream(t)
	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	tn, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip1, err := tn.ServeAPI(ctx, up)
	if err != nil {
		tn.Close()
		t.Fatalf("first ServeAPI: %v", err)
	}
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}

	tn = startTailnet(t, cfg)
	ip2, err := tn.ServeAPI(ctx, up)
	if err != nil {
		t.Fatalf("second ServeAPI: %v", err)
	}
	if ip1 != ip2 {
		t.Errorf("tailnet IP changed from %v to %v", ip1, ip2)
	}
	echoThrough(ctx, t, tn, cfg, ip2, "agent-1")
}

func TestServeAPIAfterExpire(t *testing.T) {
	up := echoUpstream(t)
	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	tn, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tn.ServeAPI(ctx, up); err != nil {
		tn.Close()
		t.Fatalf("first ServeAPI: %v", err)
	}
	if err := tn.ExpireNode(ctx, ServerHostname); err != nil {
		tn.Close()
		t.Fatalf("ExpireNode: %v", err)
	}
	if err := tn.Close(); err != nil {
		t.Fatal(err)
	}

	tn = startTailnet(t, cfg)
	ip, err := tn.ServeAPI(ctx, up)
	if err != nil {
		t.Fatalf("ServeAPI after expiry: %v", err)
	}
	echoThrough(ctx, t, tn, cfg, ip, "agent-1")
}

func TestCloseDuringServeAPI(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	tn := startTailnet(t, cfg)

	errc := make(chan error, 1)
	go func() {
		_, err := tn.ServeAPI(context.Background(), "127.0.0.1:1")
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	closed := make(chan struct{})
	go func() { tn.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("Close blocked during ServeAPI")
	}
	<-errc
}

// APIDone closes once the server node stops serving the API, not before.
func TestAPIDone(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	tn := startTailnet(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	if _, err := tn.ServeAPI(ctx, echoUpstream(t)); err != nil {
		t.Fatalf("ServeAPI: %v", err)
	}
	select {
	case <-tn.APIDone():
		t.Fatal("APIDone closed while the node serves")
	case <-time.After(200 * time.Millisecond):
	}
	tn.closeNode()
	select {
	case <-tn.APIDone():
	case <-time.After(10 * time.Second):
		t.Fatal("APIDone not closed after the node stopped")
	}
}

// ServeAgentAPI serves h on the server node's port 7443 until Close.
func TestServeAgentAPI(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	cfg.ServerNodePort = uint16(freePort(t, "udp"))
	tn := startTailnet(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "agent api") })
	if err := tn.ServeAgentAPI(ctx, h); err == nil {
		t.Fatal("ServeAgentAPI before ServeAPI succeeded")
	}

	ip, err := tn.ServeAPI(ctx, echoUpstream(t))
	if err != nil {
		t.Fatalf("ServeAPI: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- tn.ServeAgentAPI(ctx, h) }()

	key, err := tn.NodeKey(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), "agent"),
		Hostname:   "agent-1",
		ControlURL: cfg.ServerURL,
		AuthKey:    key,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	defer ts.Close()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatalf("agent up: %v", err)
	}
	client := ts.HTTPClient()
	client.Timeout = 3 * time.Second
	url := "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(AgentAPIPort)) + "/"
	for {
		resp, err := client.Get(url)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != "agent api" {
				t.Fatalf("body %q", b)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("get agent api: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	tn.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("ServeAgentAPI after Close: %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ServeAgentAPI still serving after Close")
	}
}
