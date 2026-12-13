package cli

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/juanfont/scavengers/deploy"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/cli/session"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/version"
)

// updateTimeout bounds one scav update, the download included.
const updateTimeout = 5 * time.Minute

// maxRelease is the largest scav the CLI downloads.
const maxRelease = 1 << 30

// warnTimeout bounds the lookup behind the older-than-the-server warning.
const warnTimeout = 3 * time.Second

// Tests replace these.
var (
	// runningVersion is the version of this scav.
	runningVersion = version.String
	// executable is the path of the running scav.
	executable = os.Executable
	// agentScav is where the agent's scav is installed.
	agentScav = join.ScavPath
	// releaseKey is the key a downloaded scav is checked against.
	releaseKey = func() (*mldsa.PublicKey, error) { return update.ParsePublicKey(deploy.ReleasePub) }
	// runVersion runs the scav at path with the argument version.
	runVersion = func(ctx context.Context, path string) error {
		ctx, cancel := context.WithTimeout(ctx, versionTimeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
		if err != nil {
			if msg := strings.TrimSpace(string(out)); msg != "" {
				return fmt.Errorf("%w: %s", err, msg)
			}
			return err
		}
		return nil
	}
)

// versionTimeout bounds one run of a new scav's version command.
const versionTimeout = 30 * time.Second

func updateCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return badUsage(stderr)
	}
	exe, err := executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fmt.Fprintf(stderr, "scav update: %v\n", err)
		return 1
	}
	if agent, err := filepath.EvalSymlinks(agentScav); err == nil && agent == exe {
		fmt.Fprintln(stderr, "scav update: this is the agent's scav, the server updates it")
		return 1
	}

	f, err := session.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "scav update: log in first, the server it updates from is the one you logged in to")
		} else {
			fmt.Fprintf(stderr, "scav update: %v\n", err)
		}
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	hc, err := session.HTTPClient(f.CA)
	if err != nil {
		fmt.Fprintf(stderr, "scav update: %v\n", err)
		return 1
	}
	server := strings.TrimRight(f.Server, "/")
	cfg, err := fetchCLIConfig(ctx, hc, server)
	if err != nil {
		fmt.Fprintf(stderr, "scav update: %v\n", err)
		return 1
	}
	running := runningVersion()
	if !version.Valid(running) {
		fmt.Fprintf(stderr, "scav update: this scav is %s, not a release, so it is not updated\n", running)
		return 1
	}
	if !version.Newer(cfg.Version, running) {
		fmt.Fprintf(stdout, "scav is up to date (%s)\n", running)
		return 0
	}

	data, err := fetchRelease(ctx, hc, server, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "scav update: %v\n", err)
		return 1
	}
	built, err := update.EmbeddedVersion(data)
	if err != nil {
		fmt.Fprintf(stderr, "scav update: the scav offered as %s: %v\n", cfg.Version, err)
		return 1
	}
	if built != cfg.Version {
		fmt.Fprintf(stderr, "scav update: the scav offered as %s is %s\n", cfg.Version, built)
		return 1
	}
	if !version.Newer(built, running) {
		fmt.Fprintf(stderr, "scav update: the scav offered is %s, not newer than %s\n", built, running)
		return 1
	}
	goos, goarch, err := update.EmbeddedPlatform(data)
	if err != nil {
		fmt.Fprintf(stderr, "scav update: the scav offered as %s: %v\n", cfg.Version, err)
		return 1
	}
	if goos != runtime.GOOS || goarch != runtime.GOARCH {
		fmt.Fprintf(stderr, "scav update: the server's scav is for %s/%s, this is %s/%s\n", goos, goarch, runtime.GOOS, runtime.GOARCH)
		return 1
	}
	staged, err := update.Stage(exe, data)
	if err != nil {
		fmt.Fprintf(stderr, "cannot replace %s: %v\n", exe, err)
		return 1
	}
	if err := runVersion(ctx, staged); err != nil {
		os.Remove(staged)
		fmt.Fprintf(stderr, "scav update: the scav offered as %s does not run: %v\n", built, err)
		return 1
	}
	if err := update.Install(exe, staged); err != nil {
		fmt.Fprintf(stderr, "cannot replace %s: %v\n", exe, err)
		return 1
	}
	// exe.old stays until the new scav has run where it is.
	if err := runVersion(ctx, exe); err != nil {
		if rerr := update.Rollback(exe); rerr != nil {
			fmt.Fprintf(stderr, "scav update: the new scav does not run: %v, putting the old one back: %v\n", err, rerr)
			return 1
		}
		fmt.Fprintf(stderr, "scav update: the new scav does not run, the old one is back: %v\n", err)
		return 1
	}
	if err := update.DropOld(exe); err != nil {
		fmt.Fprintf(stderr, "scav update: removing %s.old: %v\n", exe, err)
	}
	fmt.Fprintf(stdout, "scav updated from %s to %s\n", running, built)
	return 0
}

// fetchRelease downloads the scav the server offers and checks its SHA-256
// against the config and its signature against the release key.
func fetchRelease(ctx context.Context, hc *http.Client, server string, cfg *joinproto.CLIConfig) ([]byte, error) {
	pub, err := releaseKey()
	if err != nil {
		return nil, err
	}
	data, err := get(ctx, hc, server+joinproto.CLIReleasePath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); cfg.SHA256 == "" || !strings.EqualFold(got, cfg.SHA256) {
		return nil, fmt.Errorf("scav %s has sha256 %s, the server said %q", cfg.Version, got, cfg.SHA256)
	}
	sigFile, err := get(ctx, hc, server+joinproto.CLIReleasePath+".sig")
	if err != nil {
		return nil, err
	}
	sig, err := update.ParseSignature(sigFile)
	if err != nil {
		return nil, err
	}
	if err := update.Verify(pub, data, sig); err != nil {
		return nil, err
	}
	return data, nil
}

func get(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// The client's own timeout is for small answers.
	c := *hc
	c.Timeout = 0
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusServiceUnavailable:
		return nil, errors.New("the server is busy, try again in a minute")
	case http.StatusTooManyRequests:
		return nil, errors.New("the server limits downloads from your address, try again in an hour")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", req.URL.Path, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRelease+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRelease {
		return nil, fmt.Errorf("%s is larger than %d bytes", req.URL.Path, maxRelease)
	}
	return b, nil
}

// warnIfBehind says on stderr that the server carries a newer scav. It says
// nothing otherwise, and never fails the command.
func warnIfBehind(cfg *joinproto.CLIConfig, stderr io.Writer) {
	if cfg == nil || cfg.Version == "" {
		return
	}
	if running := runningVersion(); version.Newer(cfg.Version, running) {
		fmt.Fprintf(stderr, "scav %s is older than the server's %s, run scav update\n", running, cfg.Version)
	}
}

// warnIfBehindServer looks the server's version up and warns. A lookup that
// fails or is slow is ignored.
func warnIfBehindServer(ctx context.Context, f *session.File, stderr io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, warnTimeout)
	defer cancel()
	hc, err := session.HTTPClient(f.CA)
	if err != nil {
		return
	}
	cfg, err := fetchCLIConfig(ctx, hc, strings.TrimRight(f.Server, "/"))
	if err != nil {
		return
	}
	warnIfBehind(cfg, stderr)
}
