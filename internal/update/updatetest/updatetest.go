// Package updatetest builds stand-ins for a scav release in tests.
package updatetest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	mu    sync.Mutex
	built = map[Options][]byte{}
)

// Options says how to build a stand-in scav.
type Options struct {
	// Version is set as internal/version.Version, as a release sets it.
	// Empty builds one without it.
	Version string
	// GOOS and GOARCH, empty for the host's.
	GOOS, GOARCH string
	// Fail builds one that exits 1 whatever it is asked.
	Fail bool
}

// Scav returns a Go binary for this host built with internal/version.Version
// set to ver. An empty ver builds one without it.
func Scav(t testing.TB, ver string) []byte {
	t.Helper()
	return Build(t, Options{Version: ver})
}

// Build returns a stand-in scav built as o says. Builds are kept for the
// life of the test binary.
func Build(t testing.TB, o Options) []byte {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if b, ok := built[o]; ok {
		return b
	}
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	out := filepath.Join(t.TempDir(), "scav")
	var ldflags []string
	if o.Version != "" {
		ldflags = append(ldflags, "-X github.com/juanfont/scavengers/internal/version.Version="+o.Version)
	}
	if o.Fail {
		ldflags = append(ldflags, "-X main.fail=yes")
	}
	args := []string{"build", "-o", out}
	if len(ldflags) > 0 {
		args = append(args, "-ldflags", strings.Join(ldflags, " "))
	}
	args = append(args, "./internal/update/testdata/fakescav")
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Dir(strings.TrimSpace(string(gomod)))
	cmd.Env = os.Environ()
	if o.GOOS != "" {
		cmd.Env = append(cmd.Env, "GOOS="+o.GOOS)
	}
	if o.GOARCH != "" {
		cmd.Env = append(cmd.Env, "GOARCH="+o.GOARCH)
	}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building a stand-in scav %+v: %v\n%s", o, err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	built[o] = b
	return b
}
