package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

const (
	// ServerHostname is the tailnet hostname of the server's node.
	ServerHostname = "scav-server"
	// DefaultServerNodePort is the UDP port of the server's tsnet node,
	// distinct from tsnet's default 41641.
	DefaultServerNodePort = 41642
	// DefaultUpstream is the API server ServeAPI forwards to by default.
	DefaultUpstream = "127.0.0.1:6443"

	serverKeyTTL = 10 * time.Minute
	dialTimeout  = 5 * time.Second
)

// nodeState is the server's tsnet node and its listener.
type nodeState struct {
	mu sync.Mutex
	ts *tsnet.Server
	ln net.Listener
}

// ServeAPI joins the tailnet as scav-server, tagged tag:scav-server, and
// forwards every connection to tailnet port 6443 to upstream (default
// 127.0.0.1:6443). It returns the node's tailnet IPv4 once the node is up
// and listening. The node's state lives in <DataDir>/server-tsnet, so a
// restart keeps its identity and mints no key. Close stops the node.
func (t *Tailnet) ServeAPI(ctx context.Context, upstream string) (netip.Addr, error) {
	if upstream == "" {
		upstream = DefaultUpstream
	}

	t.node.mu.Lock()
	defer t.node.mu.Unlock()
	if t.node.ts != nil {
		return netip.Addr{}, errors.New("server node already running")
	}

	dir, err := filepath.Abs(t.cfg.DataDir)
	if err != nil {
		return netip.Addr{}, err
	}
	stateDir := filepath.Join(dir, "server-tsnet")

	ts := &tsnet.Server{
		Dir:        stateDir,
		Hostname:   ServerHostname,
		ControlURL: t.cfg.ServerURL,
		Port:       t.cfg.ServerNodePort,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	if ts.Port == 0 {
		ts.Port = DefaultServerNodePort
	}

	// A first start has no saved identity and needs a key.
	if _, err := os.Stat(filepath.Join(stateDir, "tailscaled.state")); errors.Is(err, os.ErrNotExist) {
		key, err := t.NodeKey(ctx, false, []string{TagServer}, serverKeyTTL)
		if err != nil {
			return netip.Addr{}, err
		}
		ts.AuthKey = key
	}

	status, err := ts.Up(ctx)
	if err != nil {
		ts.Close()
		return netip.Addr{}, fmt.Errorf("server node up: %w", err)
	}
	var ip netip.Addr
	for _, a := range status.TailscaleIPs {
		if a.Is4() {
			ip = a
			break
		}
	}
	if !ip.IsValid() {
		ts.Close()
		return netip.Addr{}, errors.New("server node has no tailnet IPv4")
	}

	ln, err := ts.Listen("tcp", ":"+strconv.Itoa(APIPort))
	if err != nil {
		ts.Close()
		return netip.Addr{}, fmt.Errorf("listening on the tailnet: %w", err)
	}

	t.node.ts, t.node.ln = ts, ln
	go forward(ln, upstream)

	return ip, nil
}

// closeNode stops the listener and the tsnet node, if running.
func (t *Tailnet) closeNode() {
	t.node.mu.Lock()
	defer t.node.mu.Unlock()
	if t.node.ln != nil {
		t.node.ln.Close()
	}
	if t.node.ts != nil {
		t.node.ts.Close()
	}
}

// forward accepts connections until ln closes.
func forward(ln net.Listener, upstream string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go proxy(c, upstream)
	}
}

// proxy copies both ways between c and a fresh connection to upstream, and
// closes both when either side finishes.
func proxy(c net.Conn, upstream string) {
	defer c.Close()
	u, err := net.DialTimeout("tcp", upstream, dialTimeout)
	if err != nil {
		return
	}
	defer u.Close()

	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(u, c)
	go cp(c, u)
	<-done
}
