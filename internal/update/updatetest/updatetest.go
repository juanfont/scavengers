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
	built = map[string][]byte{}
)

// Scav returns a Go binary built with internal/version.Version set to ver,
// as a release sets it. An empty ver builds one without it. Builds are kept
// for the life of the test binary.
func Scav(t testing.TB, ver string) []byte {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if b, ok := built[ver]; ok {
		return b
	}
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	out := filepath.Join(t.TempDir(), "scav")
	args := []string{"build", "-o", out}
	if ver != "" {
		args = append(args, "-ldflags", "-X github.com/juanfont/scavengers/internal/version.Version="+ver)
	}
	args = append(args, "./internal/update/testdata/fakescav")
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Dir(strings.TrimSpace(string(gomod)))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building a stand-in scav %s: %v\n%s", ver, err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	built[ver] = b
	return b
}
