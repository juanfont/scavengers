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

// errBusy means a reclaim or an owner session runs. The update waits for
// the next answer.
var errBusy = errors.New("a reclaim or an owner session runs")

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
// ignored, and so is every offer when the running version is not a
// release. A failure is logged and the next try waits UpdateRetry. An offer
// made while a reclaim or an owner session runs waits for the next answer.
func (d *daemon) updater(fetch fetchFunc, done chan<- struct{}) {
	var retryAt time.Time
	waiting, ignoring := false, false
	for {
		var u joinproto.AgentUpdate
		select {
		case <-d.ctx.Done():
			return
		case u = <-d.offers:
		}
		if !version.Valid(d.cfg.Version) {
			if !ignoring {
				log.Printf("update: running %s, not a release, so updates are ignored", d.cfg.Version)
			}
			ignoring = true
			continue
		}
		if !version.Newer(u.Version, d.cfg.Version) || d.cfg.Clock().Before(retryAt) {
			continue
		}
		err := d.update(u, fetch)
		switch {
		case errors.Is(err, errBusy):
			if !waiting {
				log.Printf("update: %s waits while a reclaim or an owner session runs", u.Version)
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

// update fetches u, checks its hash, its signature and the version built
// into it, then stages it next to Exe and has it extract its k3s and hook.
// None of that holds anything up. Only then, with reclaimMu taken, the new
// scav replaces Exe and the base spec is pointed at its hook. On success
// reclaimMu stays held until the process exits, so no reclaim starts that
// the exit would cut short; one asked for meanwhile runs at the next start,
// whose hold is already saved. While a reclaim or an owner session runs
// the update waits for the next answer.
func (d *daemon) update(u joinproto.AgentUpdate, fetch fetchFunc) error {
	if d.busy() {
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
	// The signature covers the bytes, not the version the server named:
	// the version must come from the signed bytes themselves.
	built, err := update.EmbeddedVersion(data)
	if err != nil {
		return fmt.Errorf("the scav offered as %s: %w", u.Version, err)
	}
	if built != u.Version {
		return fmt.Errorf("the scav offered as %s is %s", u.Version, built)
	}
	if !version.Newer(built, d.cfg.Version) {
		return fmt.Errorf("the scav offered is %s, not newer than %s", built, d.cfg.Version)
	}
	if cur, err := os.ReadFile(d.cfg.Exe); err == nil && sum(cur) == sum(data) {
		return fmt.Errorf("%s is scav %s already, yet runs as %s", d.cfg.Exe, u.Version, d.cfg.Version)
	}

	staged, err := update.Stage(d.cfg.Exe, data)
	if err != nil {
		return fmt.Errorf("staging scav %s: %w", u.Version, err)
	}
	keep := false
	defer func() {
		if !keep {
			os.Remove(staged)
		}
	}()
	newHook, err := d.newHook(staged, u.Version)
	if err != nil {
		return err
	}

	if d.busy() || !d.reclaimMu.TryLock() {
		return errBusy
	}
	if d.ctx.Err() != nil || d.m.Sessions() > 0 {
		d.reclaimMu.Unlock()
		if err := d.ctx.Err(); err != nil {
			return err
		}
		return errBusy
	}
	keep = true
	if err := update.Install(d.cfg.Exe, staged); err != nil {
		d.reclaimMu.Unlock()
		return fmt.Errorf("installing scav %s: %w", u.Version, err)
	}
	if newHook != "" {
		if err := join.SetSpecHook(d.cfg.BaseSpec, newHook); err != nil {
			err = fmt.Errorf("pointing the base spec at %s: %w", newHook, err)
			if rerr := update.Rollback(d.cfg.Exe); rerr != nil {
				err = fmt.Errorf("%w, and putting the old scav back: %v", err, rerr)
			} else {
				err = fmt.Errorf("%w, old scav put back", err)
			}
			d.reclaimMu.Unlock()
			return err
		}
		log.Printf("update: base spec runs %s", newHook)
	}
	log.Printf("update: scav %s in place, starting again", u.Version)
	return nil
}

// busy reports whether a reclaim or an owner session runs.
func (d *daemon) busy() bool {
	return d.reclaiming.Load() || d.m.Sessions() > 0
}

// newHook has the staged scav extract what it carries, and returns the hook
// the base spec should run after the update. It is empty when the spec runs
// a hook outside BinDir, given to join with --hook, which stays as it is.
func (d *daemon) newHook(staged, ver string) (string, error) {
	hook, err := d.cfg.InstallCarried(d.ctx, staged, d.cfg.BinDir)
	if err != nil {
		return "", err
	}
	cur, err := join.SpecHook(d.cfg.BaseSpec)
	if err != nil {
		return "", fmt.Errorf("base spec: %w", err)
	}
	if !d.cfg.carriedHook(cur) {
		return "", nil
	}
	want := filepath.Join(d.cfg.BinDir, ver, join.HookName)
	switch {
	case hook == "":
		return "", fmt.Errorf("scav %s carries no scav-hook, and the base spec runs a carried one", ver)
	case hook != want:
		return "", fmt.Errorf("scav %s put its hook at %s, want %s", ver, hook, want)
	}
	if info, err := os.Stat(hook); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("hook %s missing after the new scav extracted it", hook)
	}
	return hook, nil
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
