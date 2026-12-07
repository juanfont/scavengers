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
	"path/filepath"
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
)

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
	if cfg.Version == "" || version.Compare(cfg.Version, running) <= 0 {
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
	if version.Compare(built, running) <= 0 {
		fmt.Fprintf(stderr, "scav update: the scav offered is %s, not newer than %s\n", built, running)
		return 1
	}
	if err := update.Apply(exe, data); err != nil {
		fmt.Fprintf(stderr, "cannot replace %s: %v\n", exe, err)
		return 1
	}
	// The old file is only kept for an agent that may have to roll back.
	_ = update.DropOld(exe)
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
	if running := runningVersion(); version.Compare(cfg.Version, running) > 0 {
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
