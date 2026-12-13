package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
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

// fakeInfo answers RuntimeInfo with whatever was set last.
type fakeInfo struct {
	mu   sync.Mutex
	info map[string]string
	err  error
}

func (f *fakeInfo) set(info map[string]string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.info, f.err = info, err
}

func (f *fakeInfo) read(context.Context) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, f.err
}

// An ungated runtime holds the machine before the gate opens and saves the
// hold. Gated again, only that hold clears.
func TestRuntimeUngatedHoldsThenClears(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fi := &fakeInfo{}
	fi.set(criInfo(t, map[string]string{"runc": ""}), nil)
	f.cfg.RuntimeInfo = fi.read
	f.persist(state.Pause)
	f.run()

	rep := f.do(api.OpStatus)
	if rep.Phase != string(state.Quarantined) || !slices.Contains(rep.Holds, string(state.Runtime)) {
		t.Fatalf("status %+v, want quarantined with runtime", rep)
	}
	st, err := state.Load(f.cfg.StatePath)
	must(t, err)
	if _, ok := st.Holds[state.Runtime]; !ok {
		t.Fatalf("runtime hold not saved: %v", st.Holds)
	}

	fi.set(criInfo(t, map[string]string{"runc": f.cfg.BaseSpec}), nil)
	eventually(t, "the runtime hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.Runtime))
	})
	if rep := f.do(api.OpStatus); !slices.Equal(rep.Holds, []string{string(state.Pause)}) {
		t.Errorf("holds %v after the clear, want only pause", rep.Holds)
	}
}

// containerd not answering, as during an agent restart while k3s comes
// back, must not shut the gate: the reaper would stop borrowed containers.
func TestRuntimeUnreachableSetsNoHold(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fi := &fakeInfo{}
	fi.set(nil, errors.New("connection refused"))
	f.cfg.RuntimeInfo = fi.read
	f.run()
	if rep := f.waitPhase(state.Lending); len(rep.Holds) != 0 {
		t.Fatalf("holds %v while containerd is down", rep.Holds)
	}
}

// A runtime hold saved by an earlier run stays while containerd doesn't
// answer, and clears once it says both runtimes are gated.
func TestRuntimeHoldFromEarlierRunWaitsForAnswer(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fi := &fakeInfo{}
	fi.set(nil, errors.New("connection refused"))
	f.cfg.RuntimeInfo = fi.read
	f.persist(state.Runtime)
	f.run()
	time.Sleep(2 * runtimeRetry)
	if rep := f.do(api.OpStatus); !slices.Contains(rep.Holds, string(state.Runtime)) {
		t.Fatalf("runtime hold dropped while containerd is down: %v", rep.Holds)
	}
	fi.set(criInfo(t, map[string]string{"runc": f.cfg.BaseSpec}), nil)
	f.waitPhase(state.Lending)
}
