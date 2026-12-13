package daemon

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/juanfont/scavengers/internal/agent/runtime"
)

const testBaseSpec = "/etc/scav/base-spec.json"

// criInfo is CRI Status verbose info with the given handler to base spec map.
func criInfo(t *testing.T, runtimes map[string]string) map[string]string {
	t.Helper()
	rs := map[string]any{}
	for name, spec := range runtimes {
		rs[name] = map[string]any{"runtimeType": "io.containerd.runc.v2", "baseRuntimeSpec": spec}
	}
	b, err := json.Marshal(map[string]any{"containerd": map[string]any{"runtimes": rs}})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"config": string(b)}
}

func TestRuntimeCheckGated(t *testing.T) {
	info := criInfo(t, map[string]string{"runc": testBaseSpec, "nvidia": testBaseSpec, "runhcs-wcow-process": ""})
	if err := gatedRuntimes(info, testBaseSpec); err != nil {
		t.Fatal(err)
	}
}

// The integration harness has no nvidia runtime, and the server limits
// tenant pods to the handler it is configured with.
func TestRuntimeCheckNoNvidia(t *testing.T) {
	if err := gatedRuntimes(criInfo(t, map[string]string{"runc": testBaseSpec}), testBaseSpec); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeCheckUngated(t *testing.T) {
	for _, c := range []struct {
		runtimes map[string]string
		want     string
	}{
		{map[string]string{"runc": "", "nvidia": testBaseSpec}, "runtime runc runs without the Scav hook"},
		{map[string]string{"nvidia": testBaseSpec}, "runtime runc runs without the Scav hook"},
		{map[string]string{"runc": testBaseSpec, "nvidia": "/other.json"}, "runtime nvidia runs without the Scav hook"},
	} {
		err := gatedRuntimes(criInfo(t, c.runtimes), testBaseSpec)
		if err == nil || err.Error() != c.want {
			t.Errorf("%v: %v, want %q", c.runtimes, err, c.want)
		}
	}
}

func TestRuntimeCheckUnreadable(t *testing.T) {
	for _, info := range []map[string]string{nil, {"config": "{"}, {"config": "null"}} {
		err := gatedRuntimes(info, testBaseSpec)
		if err == nil || err.Error() != "containerd config unreadable" {
			t.Errorf("%v: %v", info, err)
		}
	}
}

// The CLI passes its own CRI client as Runtime. The check must still run.
func TestRuntimeInfoFromCRI(t *testing.T) {
	cri, err := runtime.NewCRI(filepath.Join(t.TempDir(), "none.sock"), "/proc", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cri.Close()
	if runtimeInfo(Config{}, cri) == nil {
		t.Fatal("no runtime check with a CRI Runtime")
	}
	called := false
	own := func(context.Context) (map[string]string, error) { called = true; return nil, nil }
	if _, _ = runtimeInfo(Config{RuntimeInfo: own}, cri)(context.Background()); !called {
		t.Fatal("RuntimeInfo given was not used")
	}
}
