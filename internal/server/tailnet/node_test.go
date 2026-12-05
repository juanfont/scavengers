package tailnet

import (
	"context"
	"io"
	"net"
	"path/filepath"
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
