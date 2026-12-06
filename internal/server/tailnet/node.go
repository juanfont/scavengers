package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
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
	upTimeout    = 60 * time.Second
	logEvery     = 30 * time.Second
)

// nodeState is the server's tsnet node and its listener.
type nodeState struct {
	mu sync.Mutex
	ts *tsnet.Server
	ln net.Listener
	// agentLn is the agent API listener, once ServeAgentAPI runs.
	agentLn  net.Listener
	starting bool
	closed   bool
	cancelUp context.CancelFunc
	// apiDone closes when the API listener stops accepting.
	apiDone chan struct{}
}

// ServeAPI joins the tailnet as scav-server, tagged tag:scav-server, and
// forwards every connection to tailnet port 6443 to upstream (default
// 127.0.0.1:6443). It returns the node's tailnet IPv4 once the node is up
// and listening. The node's state lives in <DataDir>/server-tsnet, so a
// restart keeps its identity. A fresh key is minted on every call: tsnet
// ignores it when the saved identity still works and registers again with
// it otherwise. Close stops the node, even while it is still starting.
func (t *Tailnet) ServeAPI(ctx context.Context, upstream string) (netip.Addr, error) {
	if upstream == "" {
		upstream = DefaultUpstream
	}

	dir, err := filepath.Abs(t.cfg.DataDir)
	if err != nil {
		return netip.Addr{}, err
	}
	key, err := t.NodeKey(ctx, false, []string{TagServer}, serverKeyTTL)
	if err != nil {
		return netip.Addr{}, err
	}

	ts := &tsnet.Server{
		Dir:        filepath.Join(dir, "server-tsnet"),
		Hostname:   ServerHostname,
		ControlURL: t.cfg.ServerURL,
		AuthKey:    key,
		Port:       t.cfg.ServerNodePort,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	if ts.Port == 0 {
		ts.Port = DefaultServerNodePort
	}

	upCtx, cancel := context.WithTimeout(ctx, upTimeout)
	defer cancel()

	// The lock is not held across Up, so Close can cancel a node that is
	// still starting.
	t.node.mu.Lock()
	if t.node.closed {
		t.node.mu.Unlock()
		return netip.Addr{}, errors.New("tailnet is closed")
	}
	if t.node.ts != nil || t.node.starting {
		t.node.mu.Unlock()
		return netip.Addr{}, errors.New("server node already running")
	}
	t.node.starting = true
	t.node.cancelUp = cancel
	t.node.mu.Unlock()

	ip, ln, err := t.bringUp(upCtx, ts)

	t.node.mu.Lock()
	defer t.node.mu.Unlock()
	t.node.starting = false
	t.node.cancelUp = nil
	if err == nil && t.node.closed {
		err = errors.New("tailnet closed while the server node was starting")
	}
	if err != nil {
		if ln != nil {
			ln.Close()
		}
		ts.Close()
		if errors.Is(upCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return netip.Addr{}, fmt.Errorf("server node not up after %s: %w", upTimeout, err)
		}
		return netip.Addr{}, err
	}

	t.node.ts, t.node.ln = ts, ln
	go func() {
		defer close(t.node.apiDone)
		forward(ln, upstream)
	}()

	return ip, nil
}

// APIDone is closed once the server node has stopped serving the API, by
// Close or on its own. It stays open until a ServeAPI has succeeded.
func (t *Tailnet) APIDone() <-chan struct{} {
	return t.node.apiDone
}

// ServeAgentAPI serves h on the server node's tailnet port 7443, in plain
// HTTP inside WireGuard. The node must be up: call it after ServeAPI. It
// returns nil once ctx ends or Close stops the node, and an error when
// serving stops for any other reason.
func (t *Tailnet) ServeAgentAPI(ctx context.Context, h http.Handler) error {
	t.node.mu.Lock()
	switch {
	case t.node.closed:
		t.node.mu.Unlock()
		return errors.New("tailnet is closed")
	case t.node.ts == nil:
		t.node.mu.Unlock()
		return errors.New("server node is not up")
	case t.node.agentLn != nil:
		t.node.mu.Unlock()
		return errors.New("agent API already served")
	}
	ln, err := t.node.ts.Listen("tcp", ":"+strconv.Itoa(AgentAPIPort))
	if err != nil {
		t.node.mu.Unlock()
		return fmt.Errorf("listening on the tailnet: %w", err)
	}
	t.node.agentLn = ln
	t.node.mu.Unlock()

	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err = srv.Serve(ln)
	srv.Close()

	t.node.mu.Lock()
	closed := t.node.closed
	t.node.mu.Unlock()
	if ctx.Err() != nil || closed {
		return nil
	}
	return fmt.Errorf("agent API: %w", err)
}

// bringUp starts ts and listens on the API port.
func (t *Tailnet) bringUp(ctx context.Context, ts *tsnet.Server) (netip.Addr, net.Listener, error) {
	status, err := ts.Up(ctx)
	if err != nil {
		return netip.Addr{}, nil, fmt.Errorf("server node up: %w", err)
	}
	var ip netip.Addr
	for _, a := range status.TailscaleIPs {
		if a.Is4() {
			ip = a
			break
		}
	}
	if !ip.IsValid() {
		return netip.Addr{}, nil, errors.New("server node has no tailnet IPv4")
	}
	ln, err := ts.Listen("tcp", ":"+strconv.Itoa(APIPort))
	if err != nil {
		return netip.Addr{}, nil, fmt.Errorf("listening on the tailnet: %w", err)
	}
	return ip, ln, nil
}

// closeNode stops the listener and the tsnet node, and cancels a node that
// is still starting.
func (t *Tailnet) closeNode() {
	t.node.mu.Lock()
	defer t.node.mu.Unlock()
	t.node.closed = true
	if t.node.cancelUp != nil {
		t.node.cancelUp()
	}
	if t.node.ln != nil {
		t.node.ln.Close()
	}
	if t.node.agentLn != nil {
		t.node.agentLn.Close()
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
		logDialError(upstream, err)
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

// lastDialLog is when a dial error was last logged, in Unix nanoseconds.
var lastDialLog atomic.Int64

// logDialError logs a failed upstream dial, at most once per logEvery.
func logDialError(upstream string, err error) {
	now := time.Now().UnixNano()
	last := lastDialLog.Load()
	if now-last < int64(logEvery) || !lastDialLog.CompareAndSwap(last, now) {
		return
	}
	log.Printf("tailnet: dialing API server %s: %v", upstream, err)
}
