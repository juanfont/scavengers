package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/extract"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/version"
)

// ErrUpdated is what Run returns once a new scav is in place. The caller
// exits 75, and the unit starts it again.
var ErrUpdated = errors.New("updated, start again")

// errBusy means a reclaim runs. The update waits for the next answer.
var errBusy = errors.New("a reclaim is running")

const (
	// maxRelease bounds the scav the agent downloads.
	maxRelease = 512 << 20
	// releaseTimeout bounds one download.
	releaseTimeout = 10 * time.Minute
	// installTimeout bounds the new scav extracting what it carries.
	installTimeout = 5 * time.Minute
)

// fetchFunc fetches one of the release paths from the server.
type fetchFunc func(ctx context.Context, path string) ([]byte, error)

// releaseFetch returns the fetchFunc a joined machine uses: a POST of a
// ReleaseRequest, signed like a report, to the agent API through the
// tailnet node. Tests replace it.
var releaseFetch = func(n node, serverIP, nodeName string, key *mldsa.PrivateKey) fetchFunc {
	client := &http.Client{
		Transport: &http.Transport{DialContext: n.Dial},
		Timeout:   releaseTimeout,
	}
	base := "http://" + net.JoinHostPort(serverIP, strconv.Itoa(joinproto.AgentAPIPort))
	return func(ctx context.Context, path string) ([]byte, error) {
		body, err := json.Marshal(joinproto.ReleaseRequest{NodeName: nodeName})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range joinproto.Sign(key, http.MethodPost, path, body, time.Now()) {
			req.Header[k] = v
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("server answered %s for %s", resp.Status, path)
		}
		out, err := io.ReadAll(io.LimitReader(resp.Body, maxRelease+1))
		if err != nil {
			return nil, err
		}
		if len(out) > maxRelease {
			return nil, fmt.Errorf("%s is over %d bytes", path, maxRelease)
		}
		return out, nil
	}
}

// installCarried runs the scav at exe to extract the k3s and scav-hook it
// carries into binDir, and returns the hook's path, empty when it carries
// none.
func installCarried(ctx context.Context, exe, binDir string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "install-carried", binDir)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s install-carried: %w: %s", exe, err, strings.TrimSpace(stderr.String()))
	}
	hook := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), join.HookName+" "); ok {
			hook = p
		}
	}
	return hook, nil
}

// offerUpdate hands the updater the latest offer, replacing one it has not
// taken yet.
func (d *daemon) offerUpdate(u joinproto.AgentUpdate) {
	for {
		select {
		case d.offers <- u:
			return
		default:
		}
		select {
		case <-d.offers:
		default:
		}
	}
}

// updater applies the server's offers one at a time until one is in place,
// then signals done. A version that is not newer than the running one is
// ignored. A failure is logged and the next try waits UpdateRetry. An offer
// made while a reclaim runs waits for the next answer.
func (d *daemon) updater(fetch fetchFunc, done chan<- struct{}) {
	var retryAt time.Time
	waiting := false
	for {
		var u joinproto.AgentUpdate
		select {
		case <-d.ctx.Done():
			return
		case u = <-d.offers:
		}
		if version.Compare(u.Version, d.cfg.Version) <= 0 || d.cfg.Clock().Before(retryAt) {
			continue
		}
		err := d.update(u, fetch)
		switch {
		case errors.Is(err, errBusy):
			if !waiting {
				log.Printf("update: %s waits until the reclaim is done", u.Version)
			}
			waiting = true
			continue
		case err != nil:
			waiting = false
			if d.ctx.Err() != nil {
				return
			}
			log.Printf("update failed: %v, still running %s, trying again in %s", err, d.cfg.Version, d.cfg.UpdateRetry)
			retryAt = d.cfg.Clock().Add(d.cfg.UpdateRetry)
			continue
		}
		close(done)
		return
	}
}

// update fetches u, checks its hash and signature, and puts it in place of
// Exe. The new scav then extracts its k3s and hook, and the base spec is
// pointed at that hook. No reclaim runs from the moment the new scav goes in
// until the spec is written. A failure after the new scav is in place puts
// the old one back.
func (d *daemon) update(u joinproto.AgentUpdate, fetch fetchFunc) error {
	if d.reclaiming.Load() {
		return errBusy
	}
	if d.cfg.ReleasePub == nil {
		return errors.New("no release key to check it with")
	}
	log.Printf("update: fetching %s from the server", u.Version)
	data, err := fetch(d.ctx, joinproto.ReleasePath)
	if err != nil {
		return fmt.Errorf("fetching scav %s: %w", u.Version, err)
	}
	if got := sum(data); !strings.EqualFold(got, u.SHA256) {
		return fmt.Errorf("scav %s has sha256 %s, the server said %s", u.Version, got, u.SHA256)
	}
	sigFile, err := fetch(d.ctx, joinproto.ReleasePath+".sig")
	if err != nil {
		return fmt.Errorf("fetching the signature of scav %s: %w", u.Version, err)
	}
	sig, err := update.ParseSignature(sigFile)
	if err != nil {
		return err
	}
	if err := update.Verify(d.cfg.ReleasePub, data, sig); err != nil {
		return err
	}
	if cur, err := os.ReadFile(d.cfg.Exe); err == nil && sum(cur) == sum(data) {
		return fmt.Errorf("%s is scav %s already, yet runs as %s", d.cfg.Exe, u.Version, d.cfg.Version)
	}

	if !d.reclaimMu.TryLock() {
		return errBusy
	}
	defer d.reclaimMu.Unlock()
	if err := d.ctx.Err(); err != nil {
		return err
	}
	if err := update.Apply(d.cfg.Exe, data); err != nil {
		return fmt.Errorf("installing scav %s: %w", u.Version, err)
	}
	if err := d.pointSpec(u.Version); err != nil {
		if rerr := update.Rollback(d.cfg.Exe); rerr != nil {
			return fmt.Errorf("%w, and putting the old scav back: %v", err, rerr)
		}
		return fmt.Errorf("%w, old scav put back", err)
	}
	log.Printf("update: scav %s in place, starting again", u.Version)
	return nil
}

// pointSpec has the new scav at Exe extract what it carries, and points the
// base spec at its hook when the spec runs a carried one. A hook outside
// BinDir, given to join with --hook, is left as it is.
func (d *daemon) pointSpec(ver string) error {
	hook, err := d.cfg.InstallCarried(d.ctx, d.cfg.Exe, d.cfg.BinDir)
	if err != nil {
		return err
	}
	cur, err := join.SpecHook(d.cfg.BaseSpec)
	if err != nil {
		return fmt.Errorf("base spec: %w", err)
	}
	if !d.cfg.carriedHook(cur) {
		return nil
	}
	want := filepath.Join(d.cfg.BinDir, ver, join.HookName)
	switch {
	case hook == "":
		return fmt.Errorf("scav %s carries no scav-hook, and the base spec runs a carried one", ver)
	case hook != want:
		return fmt.Errorf("scav %s put its hook at %s, want %s", ver, hook, want)
	}
	if info, err := os.Stat(hook); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("hook %s missing after the new scav extracted it", hook)
	}
	if err := join.SetSpecHook(d.cfg.BaseSpec, hook); err != nil {
		return fmt.Errorf("pointing the base spec at %s: %w", hook, err)
	}
	log.Printf("update: base spec runs %s", hook)
	return nil
}

// carriedHook reports whether p is a scav-hook extracted into BinDir.
func (c *Config) carriedHook(p string) bool {
	return filepath.Base(p) == join.HookName && filepath.Dir(filepath.Dir(p)) == filepath.Clean(c.BinDir)
}

// afterK3s runs once k3s has started, and again at each check until it
// succeeds. Once containerd answers it has read the base spec as it is now,
// so the versions in BinDir that neither this scav, its k3s nor the spec
// use are removed, and so is the scav an update replaced.
func (d *daemon) afterK3s(c *Config) bool {
	ctx, cancel := context.WithTimeout(d.ctx, callTimeout)
	_, err := d.rt.Tenants(ctx)
	cancel()
	if err != nil {
		return false
	}
	if c.HookFile != nil {
		keep := []string{c.HookFile.Version}
		if c.K3sFile != nil {
			keep = append(keep, c.K3sFile.Version)
		}
		if hook, err := join.SpecHook(c.BaseSpec); err == nil && c.carriedHook(hook) {
			keep = append(keep, filepath.Base(filepath.Dir(hook)))
		}
		if err := extract.Prune(c.BinDir, keep...); err != nil {
			log.Printf("pruning %s: %v", c.BinDir, err)
			return false
		}
	}
	if err := update.DropOld(c.Exe); err != nil {
		log.Printf("removing %s.old: %v", c.Exe, err)
		return false
	}
	return true
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
