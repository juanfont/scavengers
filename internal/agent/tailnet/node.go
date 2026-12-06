package tailnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// Node defaults.
const (
	// DefaultPort is the node's WireGuard UDP port, kept off 41641, which a
	// machine's own tailscaled uses.
	DefaultPort      = 41642
	DefaultUpTimeout = 60 * time.Second

	// markerName records which incarnation the state in Dir belongs to,
	// once that node has come up.
	markerName = "scav-node"
	backoffMin = time.Second
	backoffMax = 30 * time.Second
)

// Config is a Node's settings.
type Config struct {
	// Dir holds the node's state, made 0700.
	Dir string
	// Hostname is the incarnation's node name. It also tells this
	// incarnation's state from an earlier one's.
	Hostname   string
	ControlURL string
	// AuthKey registers the node. It is sent only until the node has come
	// up once; after that the saved state is the node's identity.
	AuthKey string
	// Port defaults to DefaultPort, UpTimeout to DefaultUpTimeout.
	Port      uint16
	UpTimeout time.Duration
	// Logf gets the node's own messages, failures at most once a minute.
	// Default log.Printf. tsnet's logs are dropped.
	Logf func(format string, args ...any)
}

// Node is a tsnet node that keeps trying to come up until it is closed.
type Node struct {
	cfg    Config
	cancel context.CancelFunc
	done   chan struct{}
	up     chan struct{}

	mu sync.Mutex
	ts *tsnet.Server
}

// errNotUp is Dial's answer before the node is up.
var errNotUp = errors.New("tailnet node not up yet")

// Start brings the node up in the background, retrying with backoff until
// it is up or ctx ends or Close is called.
func Start(ctx context.Context, c Config) *Node {
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.UpTimeout <= 0 {
		c.UpTimeout = DefaultUpTimeout
	}
	if c.Logf == nil {
		c.Logf = log.Printf
	}
	ctx, cancel := context.WithCancel(ctx)
	n := &Node{cfg: c, cancel: cancel, done: make(chan struct{}), up: make(chan struct{})}
	go n.run(ctx)
	return n
}

// Up is closed once the node is up.
func (n *Node) Up() <-chan struct{} { return n.up }

// Dial dials addr on the tailnet. It fails at once until the node is up.
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	ts := n.ts
	n.mu.Unlock()
	if ts == nil {
		return nil, errNotUp
	}
	return ts.Dial(ctx, network, addr)
}

// Close stops the node and waits for it.
func (n *Node) Close() error {
	n.cancel()
	<-n.done
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ts == nil {
		return nil
	}
	err := n.ts.Close()
	n.ts = nil
	return err
}

func (n *Node) run(ctx context.Context) {
	defer close(n.done)
	var lim limiter
	wait := backoffMin
	for {
		ts, ip, err := n.attempt(ctx)
		if err == nil {
			n.mu.Lock()
			n.ts = ts
			n.mu.Unlock()
			close(n.up)
			n.cfg.Logf("tailnet: up as %s, %s", n.cfg.Hostname, ip)
			return
		}
		if ctx.Err() != nil {
			return
		}
		if lim.allow(time.Now()) {
			n.cfg.Logf("tailnet: node not up, retrying: %v", err)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(2*wait, backoffMax)
	}
}

// attempt runs one Up. On failure the server is closed again, so the next
// attempt starts clean.
func (n *Node) attempt(ctx context.Context) (*tsnet.Server, string, error) {
	key, err := prepare(n.cfg.Dir, n.cfg.Hostname, n.cfg.AuthKey)
	if err != nil {
		return nil, "", err
	}
	ts := &tsnet.Server{
		Dir:        n.cfg.Dir,
		Hostname:   n.cfg.Hostname,
		ControlURL: n.cfg.ControlURL,
		AuthKey:    key,
		Port:       n.cfg.Port,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	upCtx, cancel := context.WithTimeout(ctx, n.cfg.UpTimeout)
	defer cancel()
	st, err := ts.Up(upCtx)
	if err == nil {
		err = markUp(n.cfg.Dir, n.cfg.Hostname)
	}
	if err != nil {
		ts.Close()
		return nil, "", err
	}
	ip := "no address"
	if len(st.TailscaleIPs) > 0 {
		ip = st.TailscaleIPs[0].String()
	}
	return ts, ip, nil
}

// prepare makes dir and returns the key to start with: key until this
// incarnation's node has come up once, then none. State left by another
// incarnation is removed first.
func prepare(dir, hostname, key string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, markerName))
	switch {
	case err == nil && string(bytes.TrimSpace(b)) == hostname:
		key = ""
	case err == nil:
		if err := os.RemoveAll(dir); err != nil {
			return "", fmt.Errorf("removing an earlier install's tailnet state: %w", err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return key, os.Chmod(dir, 0o700)
}

// markUp records that hostname's node has come up from the state in dir.
func markUp(dir, hostname string) error {
	p := filepath.Join(dir, markerName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(hostname+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
