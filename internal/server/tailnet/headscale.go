// Package tailnet runs Scav's own tailnet: Headscale embedded in the
// server process, with the policy the server writes.
//
// Headscale serves control and its embedded DERP on Config.ListenAddr, over
// HTTPS when TLSCertFile and TLSKeyFile are set. Its state lives in
// Config.DataDir: the database, the Noise and DERP keys, the policy file
// and the CLI socket.
//
// Process-wide state: Headscale logs through zerolog's global logger, and
// its debug knobs (HEADSCALE_DEBUG_*) are tailscale envknobs, read once per
// process unless set with envknob.Setenv. Nothing else is shared between
// two Tailnets in one process, so a test can start, stop and start again
// on one directory. Tests that set a knob are not parallel.
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/config"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
)

// ErrNodeNotFound is returned when no tailnet node has the hostname asked for.
var ErrNodeNotFound = errors.New("tailnet node not found")

// startTimeout bounds how long Start waits for Headscale to listen.
const startTimeout = 30 * time.Second

// Config is where Headscale listens and keeps its state.
type Config struct {
	// ServerURL is the URL clients reach Headscale at, e.g.
	// https://scav.example.com:8443. Its port is ListenAddr's.
	ServerURL string
	// ListenAddr is the host:port Headscale serves control and DERP on.
	ListenAddr string
	// DataDir holds Headscale's database, keys, policy and socket.
	DataDir string
	// TLSCertFile and TLSKeyFile turn on HTTPS on ListenAddr.
	TLSCertFile string
	TLSKeyFile  string
	// STUNAddr is the UDP host:port of the embedded STUN server.
	STUNAddr string
	// ServerNodePort is the UDP port the server's own tsnet node binds.
	// Zero means DefaultServerNodePort.
	ServerNodePort uint16
}

// Tailnet is a running embedded Headscale.
type Tailnet struct {
	cfg     Config
	node    nodeState
	app     *hscontrol.Headscale
	user    types.UserID
	cancel  context.CancelFunc
	closing atomic.Bool
	done    chan struct{} // closed when Serve has returned
	err     error         // set before done closes
}

// Start writes the policy, starts Headscale and makes sure the user scav
// exists. Headscale runs until ctx ends or Close is called.
func Start(ctx context.Context, c Config) (*Tailnet, error) {
	cfg, err := headscaleConfig(c)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)

	app, err := hscontrol.NewHeadscale(runCtx, cfg)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("starting headscale: %w", err)
	}

	t := &Tailnet{cfg: c, app: app, cancel: cancel, done: make(chan struct{})}
	t.node.apiDone = make(chan struct{})
	go t.serve(runCtx)

	err = t.waitReady(ctx)
	if err == nil {
		err = t.ensureUser()
	}
	if err != nil {
		t.Close()
		return nil, err
	}

	return t, nil
}

// serve runs Headscale until it stops, and records why.
func (t *Tailnet) serve(ctx context.Context) {
	defer close(t.done)
	err := t.app.Serve(ctx)
	switch {
	case err != nil:
		t.err = fmt.Errorf("headscale: %w", err)
	case !t.closing.Load():
		// Serve returns nil when its context ends: the caller's ctx did.
		t.err = fmt.Errorf("headscale stopped: %w", context.Cause(ctx))
	}
}

// Done is closed once Headscale has stopped, by Close or on its own.
func (t *Tailnet) Done() <-chan struct{} {
	return t.done
}

// Err says why Headscale stopped: nil while it runs and after a clean
// Close, an error when it failed or its context ended.
func (t *Tailnet) Err() error {
	select {
	case <-t.done:
		return t.err
	default:
		return nil
	}
}

// Close stops Headscale and waits until it has closed its database. It
// returns the error Headscale stopped with, nil after a clean stop.
func (t *Tailnet) Close() error {
	t.closing.Store(true)
	t.closeNode()
	t.cancel()
	<-t.done
	return t.err
}

// NodeKey mints a pre-auth key for the user scav carrying tags. It is
// single use unless reusable, and expires after ttl. Every tag must be one
// the policy owns.
func (t *Tailnet) NodeKey(ctx context.Context, reusable bool, tags []string, ttl time.Duration) (string, error) {
	key, _, err := t.NodeKeyID(ctx, reusable, tags, ttl)
	return key, err
}

// NodeKeyID is NodeKey, and also returns the key's Headscale id. Nodes that
// register with the key carry that id, which ExpireByKey uses.
func (t *Tailnet) NodeKeyID(ctx context.Context, reusable bool, tags []string, ttl time.Duration) (string, uint64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if len(tags) == 0 {
		return "", 0, errors.New("node key needs at least one tag")
	}
	if ttl <= 0 {
		return "", 0, errors.New("node key needs a positive ttl")
	}

	exp := time.Now().Add(ttl)
	_, made, err := t.app.GetState().CreateAuthKeyIf(hsdb.NewPreAuthKey{
		User:        &t.user,
		Tags:        slices.Clone(tags),
		Reusable:    reusable,
		Expiration:  &exp,
		Description: "scav",
	}, func(pol state.TagPolicy) error {
		for _, tag := range tags {
			if !pol.TagExists(tag) {
				return fmt.Errorf("tag %s is not in the tailnet policy", tag)
			}
		}
		return nil
	})
	if err != nil {
		return "", 0, fmt.Errorf("minting node key: %w", err)
	}

	return made.Key, made.ID, nil
}

// ExpireByKey is RevokeKey, then ExpireNodesByKey.
func (t *Tailnet) ExpireByKey(ctx context.Context, keyID uint64) error {
	if err := t.RevokeKey(ctx, keyID); err != nil {
		return err
	}
	return t.ExpireNodesByKey(ctx, keyID)
}

// RevokeKey revokes the pre-auth key with id keyID, so it can register no node
// from now on. A key that no longer exists is not an error.
//
// A registration with the key that has not committed when RevokeKey answers is
// refused. One that has committed may still be missing from the node list for a
// moment: Headscale commits a new node, then adds it to its NodeStore. Callers
// that need every node of the key gone must call ExpireNodesByKey again after a
// while, as enrol's retirement does.
func (t *Tailnet) RevokeKey(ctx context.Context, keyID uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := t.app.GetState().RevokePreAuthKey(keyID)
	if err != nil && !errors.Is(err, hsdb.ErrPreAuthKeyNotFound) {
		return fmt.Errorf("revoking tailnet key %d: %w", keyID, err)
	}
	return nil
}

// ExpireNodesByKey expires every listed node that registered with the pre-auth
// key keyID and is not expired yet, whatever hostname it reports. No such node
// is not an error.
func (t *Tailnet) ExpireNodesByKey(ctx context.Context, keyID uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st := t.app.GetState()
	now := time.Now()
	for _, nv := range st.ListNodes().All() {
		id := nv.AuthKeyID()
		if !id.Valid() || id.Get() != keyID || nv.IsExpired() {
			continue
		}
		_, ch, err := st.ExpireNodeAt(nv.ID(), now)
		if err != nil {
			return fmt.Errorf("expiring tailnet node %s of key %d: %w", nv.Hostname(), keyID, err)
		}
		t.app.Change(ch)
	}
	return nil
}

// ExpireNode expires every tailnet node with hostname, which logs it out:
// it cannot reach the tailnet again without a new key.
func (t *Tailnet) ExpireNode(ctx context.Context, hostname string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	st := t.app.GetState()
	now := time.Now()
	found := false

	for _, nv := range st.ListNodes().All() {
		if nv.Hostname() != hostname {
			continue
		}
		found = true

		_, ch, err := st.ExpireNodeAt(nv.ID(), now)
		if err != nil {
			return fmt.Errorf("expiring tailnet node %s: %w", hostname, err)
		}
		t.app.Change(ch)
	}

	if !found {
		return fmt.Errorf("%w: %s", ErrNodeNotFound, hostname)
	}

	return nil
}

// headscaleConfig builds Headscale's configuration from c and writes the
// policy file it reads.
func headscaleConfig(c Config) (*types.Config, error) {
	if c.ServerURL == "" || c.ListenAddr == "" || c.DataDir == "" || c.STUNAddr == "" {
		return nil, errors.New("tailnet config needs ServerURL, ListenAddr, DataDir and STUNAddr")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return nil, errors.New("tailnet config needs both TLSCertFile and TLSKeyFile, or neither")
	}

	dir, err := filepath.Abs(c.DataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating tailnet data dir: %w", err)
	}

	policyPath := filepath.Join(dir, "policy.hujson")
	if err := os.WriteFile(policyPath, Policy(), 0o600); err != nil {
		return nil, fmt.Errorf("writing tailnet policy: %w", err)
	}

	cfg := config.Default()
	cfg.ConfigDir = dir
	cfg.ServerURL = c.ServerURL
	cfg.Addr = types.ListenAddr(c.ListenAddr)
	cfg.MetricsAddr = ""
	cfg.UnixSocket = filepath.Join(dir, "headscale.sock")
	cfg.UnixSocketPermission = 0o700
	cfg.DisableUpdateCheck = true
	cfg.Noise.PrivateKeyPath = filepath.Join(dir, "noise_private.key")

	cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile, Path: policyPath}

	cfg.DERP.Server.Enabled = true
	cfg.DERP.Server.RegionID = 999
	cfg.DERP.Server.RegionCode = "scav"
	cfg.DERP.Server.RegionName = "Scav"
	cfg.DERP.Server.STUNAddr = types.ListenAddr(c.STUNAddr)
	cfg.DERP.Server.PrivateKeyPath = filepath.Join(dir, "derp_server_private.key")
	cfg.DERP.Server.AutomaticallyAddEmbeddedDerpRegion = true
	cfg.DERP.URLs = nil // only our own relay
	cfg.DERP.AutoUpdate = false

	cfg.Database.Sqlite.Path = filepath.Join(dir, "db.sqlite")

	// Agents use tsnet, so DNS never reaches the host.
	cfg.DNSConfig.OverrideLocalDNS = false

	cfg.TLS.CertPath = c.TLSCertFile
	cfg.TLS.KeyPath = c.TLSKeyFile
	cfg.TLS.ACME.CacheDir = filepath.Join(dir, "acme")

	cfg.AutoUpdate.CheckVersions = false
	cfg.Taildrop.Enabled = false
	cfg.TailSQL.StateDir = filepath.Join(dir, "tailsql")

	return &cfg, nil
}

// waitReady waits until Headscale says it is ready, which it does once
// every listener is bound and every component has started, or until Serve
// fails, for example on a port already in use.
func (t *Tailnet) waitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/ready", nil)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()

	for {
		rec := httptest.NewRecorder()
		t.app.ReadyHandler(rec, req)
		if rec.Code == http.StatusOK {
			return nil
		}

		select {
		case <-t.done:
			if t.err == nil {
				return errors.New("headscale stopped while starting")
			}
			return t.err
		case <-ctx.Done():
			return fmt.Errorf("headscale not ready: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

// ensureUser finds or creates the user scav.
func (t *Tailnet) ensureUser() error {
	st := t.app.GetState()

	users, err := st.ListAllUsers()
	if err != nil {
		return fmt.Errorf("listing tailnet users: %w", err)
	}
	for _, u := range users {
		if u.Name == User {
			t.user = *u.TypedID()
			return nil
		}
	}

	u, ch, err := st.CreateLocalUser(types.User{Name: User})
	if err != nil {
		return fmt.Errorf("creating tailnet user %s: %w", User, err)
	}
	t.app.Change(ch)
	t.user = *u.TypedID()

	return nil
}
