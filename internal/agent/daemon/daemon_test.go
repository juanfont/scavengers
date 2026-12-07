package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/reclaim"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/agent/statelock"
	"github.com/juanfont/scavengers/internal/joinproto"
)

const tenantID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeRT is a runtime whose containers are running until stopped.
type fakeRT struct {
	mu       sync.Mutex
	running  map[string]bool
	stops    []string
	stopHook func(id string)
	// cached is the last Tenants result, as runtime.CRI keeps it.
	cached []runtime.Container
	// listDelay slows every Tenants call down.
	listDelay time.Duration
	// uids gives containers a pod UID.
	uids map[string]string
	// listErr fails every Tenants call.
	listErr error
}

// Cached returns the last Tenants result.
func (f *fakeRT) Cached() []runtime.Container {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.cached)
}

func newFakeRT() *fakeRT { return &fakeRT{running: map[string]bool{}, uids: map[string]string{}} }

func (f *fakeRT) add(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running[id] = true
}

func (f *fakeRT) stopped() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.stops)
}

func (f *fakeRT) Tenants(ctx context.Context) ([]runtime.Container, error) {
	f.mu.Lock()
	delay := f.listDelay
	f.mu.Unlock()
	time.Sleep(delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []runtime.Container
	for id, r := range f.running {
		if r {
			out = append(out, runtime.Container{ID: id, Namespace: "team", Pod: "p-" + id[:4], Running: true,
				CgroupPath: "/kubepods/" + id, PodUID: f.uids[id]})
		}
	}
	f.cached = slices.Clone(out)
	return out, nil
}

// TenantIDs lists every tenant the runtime knows, stopped ones included.
func (f *fakeRT) TenantIDs(ctx context.Context) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for id := range f.running {
		out[id] = true
	}
	return out, nil
}

func (f *fakeRT) Stop(ctx context.Context, id string) error {
	if f.stopHook != nil {
		f.stopHook(id)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running[id] = false
	f.stops = append(f.stops, id)
	return nil
}

func (f *fakeRT) State(ctx context.Context, id string) (running, gone bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.running[id]
	if !ok {
		return false, true, nil
	}
	return r, !r, nil
}

type fixture struct {
	t   *testing.T
	cfg Config
	rt  *fakeRT
	gpu *fake.Fake
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	// Short paths: unix socket paths are limited to 108 bytes.
	dir, err := os.MkdirTemp("", "scavd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cg := filepath.Join(dir, "cg")
	must(t, os.MkdirAll(cg, 0o755))
	must(t, os.WriteFile(filepath.Join(cg, "cgroup.controllers"), []byte("cpu memory pids\n"), 0o644))
	procRoot := filepath.Join(dir, "proc")
	must(t, os.MkdirAll(procRoot, 0o755))

	f := &fixture{t: t, rt: newFakeRT(), gpu: fake.New(gpu.Device{UUID: "GPU-0"})}
	f.cfg = Config{
		StatePath:      filepath.Join(dir, "state", "state.json"),
		HookSocket:     filepath.Join(dir, "run", "hook.sock"),
		OwnerSocket:    filepath.Join(dir, "run", "agent.sock"),
		ProcRoot:       procRoot,
		CgroupRoot:     cg,
		GPU:            f.gpu,
		Runtime:        f.rt,
		OwnerInterval:  50 * time.Millisecond,
		SettleInterval: 20 * time.Millisecond,
		ReapInterval:   100 * time.Millisecond,
		TickInterval:   50 * time.Millisecond,
		SettleTimeout:  200 * time.Millisecond,
		VerifyTimeout:  300 * time.Millisecond,
	}
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) persist(holds ...state.Reason) {
	f.t.Helper()
	st := state.State{Holds: map[state.Reason]state.Hold{}}
	for _, r := range holds {
		st.Holds[r] = state.Hold{Since: time.Now(), Note: "test"}
	}
	must(f.t, state.Save(f.cfg.StatePath, st))
}

// start runs the daemon until the test ends and waits for the owner socket.
func (f *fixture) start() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f.cfg) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			f.t.Error("Run did not return")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if c, err := net.Dial("unix", f.cfg.OwnerSocket); err == nil {
			c.Close()
			return
		}
		select {
		case err := <-done:
			f.t.Fatalf("Run returned early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			f.t.Fatal("owner socket never came up")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fixture) do(op string) api.Reply {
	f.t.Helper()
	c, err := api.Dial(f.cfg.OwnerSocket)
	must(f.t, err)
	rep, err := c.Do(api.Request{Op: op})
	must(f.t, err)
	return rep
}

func (f *fixture) waitPhase(p state.Phase) api.Reply {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		rep := f.do(api.OpStatus)
		if rep.Phase == string(p) {
			return rep
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("phase %s, want %s (holds %v)", rep.Phase, p, rep.Holds)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dialable(path string) bool {
	c, err := net.Dial("unix", path)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func TestStartupReapsBeforeOpeningGate(t *testing.T) {
	f := newFixture(t)
	f.persist(state.Owner)
	f.rt.add(tenantID)
	var mu sync.Mutex
	var early []string
	f.rt.stopHook = func(id string) {
		mu.Lock()
		defer mu.Unlock()
		if dialable(f.cfg.OwnerSocket) || dialable(f.cfg.HookSocket) {
			early = append(early, id)
		}
	}
	f.start()
	if got := f.rt.stopped(); len(got) == 0 || got[0] != tenantID {
		t.Fatalf("stops when the owner socket accepted = %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(early) > 0 {
		t.Fatalf("stopped %v after a socket was already accepting", early)
	}
	f.waitPhase(state.OwnerHeld)
}

func TestStartRefusesWithoutCgroupV2(t *testing.T) {
	f := newFixture(t)
	must(t, os.Remove(filepath.Join(f.cfg.CgroupRoot, "cgroup.controllers")))
	err := Run(context.Background(), f.cfg)
	if err == nil || !strings.Contains(err.Error(), "scav needs cgroup v2") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(f.cfg.StatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state touched before the cgroup check: %v", err)
	}
}

func TestReaperKillsWhileShut(t *testing.T) {
	t.Run("shut", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.ReapInterval = 0 // the default, 1 s
		f.persist(state.Admin)
		f.start()
		f.rt.add(tenantID)
		deadline := time.Now().Add(2 * time.Second)
		for !slices.Contains(f.rt.stopped(), tenantID) {
			if time.Now().After(deadline) {
				t.Fatal("tenant not stopped within 2 s while the gate is shut")
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	t.Run("open", func(t *testing.T) {
		f := newFixture(t)
		f.start()
		f.waitPhase(state.Lending)
		f.rt.add(tenantID)
		time.Sleep(500 * time.Millisecond)
		if got := f.rt.stopped(); len(got) > 0 {
			t.Fatalf("stopped %v with the gate open", got)
		}
	})
}

func TestReclaimFailureQuarantines(t *testing.T) {
	f := newFixture(t)
	// pid 4242 belongs to the tenant and never leaves the card.
	pidDir := filepath.Join(f.cfg.ProcRoot, "4242")
	must(t, os.MkdirAll(pidDir, 0o755))
	must(t, os.WriteFile(filepath.Join(pidDir, "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-"+tenantID+".scope\n"), 0o644))
	f.gpu.Add("GPU-0", gpu.Process{PID: 4242, UsedBytes: 1 << 30, Compute: true})
	f.rt.add(tenantID)
	f.start()
	f.waitPhase(state.Lending)

	rep := f.do(api.OpReclaim)
	if rep.OK || rep.Error == "" {
		t.Fatalf("reclaim reply = %+v", rep)
	}
	if rep.Phases["total"] == "" {
		t.Fatalf("no phases in %+v", rep)
	}
	st := f.do(api.OpStatus)
	if st.Phase != string(state.Quarantined) || !slices.Contains(st.Holds, string(state.VerifyFailed)) || !slices.Contains(st.Holds, string(state.Owner)) {
		t.Fatalf("status = %+v", st)
	}
}

func TestOwnerCommands(t *testing.T) {
	f := newFixture(t)
	f.cfg.Cooldown = 7 * time.Minute
	f.rt.add(tenantID)
	f.start()
	f.waitPhase(state.Lending)

	if rep := f.do(api.OpPause); !rep.OK {
		t.Fatalf("pause = %+v", rep)
	}
	st := f.waitPhase(state.Quarantined)
	if !slices.Equal(st.Holds, []string{"pause"}) {
		t.Fatalf("holds = %v", st.Holds)
	}
	if rep := f.do(api.OpResume); !rep.OK {
		t.Fatalf("resume = %+v", rep)
	}
	f.waitPhase(state.Lending)

	rep := f.do(api.OpReclaim)
	if !rep.OK || rep.Phases["total"] == "" {
		t.Fatalf("reclaim = %+v", rep)
	}
	if _, err := time.ParseDuration(rep.Phases["total"]); err != nil {
		t.Fatalf("total %q: %v", rep.Phases["total"], err)
	}
	if !slices.Contains(f.rt.stopped(), tenantID) {
		t.Fatal("tenant not stopped by reclaim")
	}
	f.waitPhase(state.OwnerHeld)

	if rep := f.do(api.OpRelease); !rep.OK || rep.Cooldown != "7m0s" {
		t.Fatalf("release = %+v, want ok and cooldown %s", rep, f.cfg.Cooldown)
	}
	f.waitPhase(state.Cooldown)
}

func TestExecSessionHoldsUntilClosed(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.waitPhase(state.Lending)

	c, err := api.Dial(f.cfg.OwnerSocket)
	must(t, err)
	s, rep, err := c.Exec(context.Background())
	must(t, err)
	if !rep.OK {
		t.Fatalf("exec = %+v", rep)
	}
	f.waitPhase(state.OwnerHeld)
	s.Release()
	f.waitPhase(state.Cooldown)
}

func TestHookAdmitsOnlyWhileLending(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.waitPhase(state.Lending)
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	if rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: "c1", Namespace: "team", Pod: "p"}); err != nil || !rep.OK {
		t.Fatalf("admit while lending = %+v, %v", rep, err)
	}
	// c1 is unknown to the runtime, so the settle loop sees it gone.
	deadline := time.Now().Add(2 * time.Second)
	for f.do(api.OpStatus).Inflight != 0 {
		if time.Now().After(deadline) {
			t.Fatal("admission never settled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.do(api.OpPause)
	rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: "c2", Namespace: "team", Pod: "p"})
	if err != nil || rep.OK || rep.Error == "" {
		t.Fatalf("admit while paused = %+v, %v", rep, err)
	}
}

func TestSocketModes(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	f := newFixture(t)
	f.start()
	f.assertSocketModes()
	// The umask set around net.Listen is restored.
	if got := syscall.Umask(0o022); got != 0o022 {
		t.Fatalf("umask after start = %#o, want 022", got)
	}
}

func (f *fixture) assertSocketModes() {
	f.t.Helper()
	for path, want := range map[string]os.FileMode{f.cfg.HookSocket: 0o600, f.cfg.OwnerSocket: 0o660} {
		fi, err := os.Stat(path)
		must(f.t, err)
		if fi.Mode().Perm() != want {
			f.t.Fatalf("%s mode %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
}

func TestDriverMismatchHolds(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	mismatch := true
	f.cfg.DriverInterval = 50 * time.Millisecond
	f.cfg.DriverCheck = func() (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return mismatch, nil
	}
	f.start()
	st := f.waitPhase(state.Quarantined)
	if !slices.Contains(st.Holds, string(state.DriverMismatch)) {
		t.Fatalf("holds = %v", st.Holds)
	}
	mu.Lock()
	mismatch = false
	mu.Unlock()
	f.waitPhase(state.Lending)
}

func TestGPUUnreadableAtStartNeverOpens(t *testing.T) {
	f := newFixture(t)
	f.cfg.GPU = failingGPU{errors.New("nvml gone")}
	// Only the poll before Start can see it in time.
	f.cfg.OwnerInterval = time.Hour
	f.start()
	st := f.do(api.OpStatus)
	if st.Phase != string(state.Quarantined) || !slices.Contains(st.Holds, string(state.GPUUnreadable)) {
		t.Fatalf("status = %+v", st)
	}
}

func TestGPUUnreadableHoldFromBeforeRestartClears(t *testing.T) {
	f := newFixture(t)
	f.persist(state.GPUUnreadable)
	f.start()
	f.waitPhase(state.Lending)
}

type failingGPU struct{ err error }

func (g failingGPU) Devices() ([]gpu.Device, error)          { return nil, g.err }
func (g failingGPU) Processes(string) ([]gpu.Process, error) { return nil, g.err }

func TestSuccessfulReclaimClearsVerifyFailed(t *testing.T) {
	f := newFixture(t)
	pidDir := filepath.Join(f.cfg.ProcRoot, "4242")
	must(t, os.MkdirAll(pidDir, 0o755))
	must(t, os.WriteFile(filepath.Join(pidDir, "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-"+tenantID+".scope\n"), 0o644))
	f.gpu.Add("GPU-0", gpu.Process{PID: 4242, UsedBytes: 1 << 30, Compute: true})
	f.rt.add(tenantID)
	f.start()
	f.waitPhase(state.Lending)

	if rep := f.do(api.OpReclaim); rep.OK {
		t.Fatalf("first reclaim = %+v", rep)
	}
	st := f.do(api.OpStatus)
	if st.Phase != string(state.Quarantined) || !slices.Contains(st.Holds, string(state.VerifyFailed)) {
		t.Fatalf("after failure: %+v", st)
	}

	f.gpu.Remove(4242)
	if rep := f.do(api.OpReclaim); !rep.OK {
		t.Fatalf("second reclaim = %+v", rep)
	}
	st = f.do(api.OpStatus)
	if st.Phase != string(state.OwnerHeld) || slices.Contains(st.Holds, string(state.VerifyFailed)) {
		t.Fatalf("after success: %+v", st)
	}
}

func TestStartupReclaimClearsVerifyFailed(t *testing.T) {
	f := newFixture(t)
	f.persist(state.VerifyFailed)
	f.start()
	f.waitPhase(state.Lending)
}

// testClock is a settable clock safe for concurrent use.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// hostJob puts a process outside any container in procRoot.
func (f *fixture) hostJob(pid int, start int) {
	f.t.Helper()
	dir := filepath.Join(f.cfg.ProcRoot, strconv.Itoa(pid))
	must(f.t, os.MkdirAll(dir, 0o755))
	must(f.t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/user.slice/user-1000.slice/session-1.scope\n"), 0o644))
	// Field 22 is the start time.
	stat := strconv.Itoa(pid) + " (train) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + strconv.Itoa(start) + " 0 0\n"
	must(f.t, os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644))
	f.gpu.Add("GPU-0", gpu.Process{PID: pid, UsedBytes: 1 << 20, Compute: true})
}

func TestOwnerLoopSkipsReclaimWhileVerified(t *testing.T) {
	f := newFixture(t)
	clock := &testClock{now: time.Unix(1_000_000, 0)}
	f.cfg.Clock = clock.Now
	var mu sync.Mutex
	reclaims := 0
	afterReclaim = func(reclaim.Result) { mu.Lock(); reclaims++; mu.Unlock() }
	t.Cleanup(func() { afterReclaim = nil })
	count := func() int { mu.Lock(); defer mu.Unlock(); return reclaims }
	waitCount := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for count() < n {
			if time.Now().After(deadline) {
				t.Fatalf("reclaims = %d, want %d", count(), n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	f.start()
	f.waitPhase(state.Lending)

	f.hostJob(500, 777)
	waitCount(1)
	f.waitPhase(state.OwnerHeld)
	// Many owner polls with the same job: no second reclaim.
	time.Sleep(10 * f.cfg.OwnerInterval)
	if n := count(); n != 1 {
		t.Fatalf("reclaims with the same host job = %d, want 1", n)
	}
	// A second host job under the same verified hold: still none.
	f.hostJob(501, 778)
	time.Sleep(10 * f.cfg.OwnerInterval)
	if n := count(); n != 1 {
		t.Fatalf("reclaims with a new job under a verified hold = %d, want 1", n)
	}

	// The jobs end, cooldown passes, the machine lends again.
	f.gpu.Remove(500)
	f.gpu.Remove(501)
	f.waitPhase(state.Cooldown)
	clock.Add(11 * time.Minute)
	f.waitPhase(state.Lending)

	f.hostJob(502, 779)
	waitCount(2)
	f.waitPhase(state.OwnerHeld)
}

// waitCached waits until the runtime's cache holds id with its cgroup path
// and returns how long that took.
func (f *fixture) waitCached(id string, within time.Duration) time.Duration {
	f.t.Helper()
	start := time.Now()
	for {
		for _, c := range f.rt.Cached() {
			if c.ID == id && c.CgroupPath == "/kubepods/"+id {
				return time.Since(start)
			}
		}
		if time.Since(start) > within {
			f.t.Fatalf("tenant %s not cached with its cgroup path within %v", id[:12], within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCacheFreshWhileLending(t *testing.T) {
	f := newFixture(t)
	f.cfg.Cached = f.rt.Cached
	f.cfg.ReapInterval = 0 // the default, 1 s
	f.start()
	f.waitPhase(state.Lending)
	f.rt.add(tenantID)
	took := f.waitCached(tenantID, 1500*time.Millisecond)
	t.Logf("cached %v after the tenant appeared", took)
	if got := f.rt.stopped(); len(got) > 0 {
		t.Fatalf("stopped %v with the gate open", got)
	}
}

func TestSettleRefreshesCache(t *testing.T) {
	f := newFixture(t)
	f.cfg.Cached = f.rt.Cached
	f.cfg.SettleInterval = 0 // the default, 200 ms
	f.cfg.ReapInterval = time.Hour
	f.start()
	f.waitPhase(state.Lending)
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	f.rt.add(tenantID) // created and started by the runtime once admitted
	if rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: tenantID, Namespace: "team", Pod: "p"}); err != nil || !rep.OK {
		t.Fatalf("admit = %+v, %v", rep, err)
	}
	took := f.waitCached(tenantID, 600*time.Millisecond)
	t.Logf("cached %v after the admission", took)
}

// A scav join or leave holds the same lock. The agent says so in the same
// words join and leave use.
func TestAgentRefusedWhileJoinRuns(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Dir(f.cfg.StatePath)
	must(t, os.MkdirAll(dir, 0o700))
	l, err := statelock.Acquire(dir)
	must(t, err)
	defer l.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = Run(ctx, f.cfg)
	if !errors.Is(err, join.ErrLocked) || !strings.Contains(err.Error(), "the scav agent or another join or leave is running") {
		t.Fatalf("Run while the lock is held = %v", err)
	}
}

func TestSecondAgentRefused(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.waitPhase(state.Lending)
	hookBefore, err := os.Stat(f.cfg.HookSocket)
	must(t, err)

	// Bounded, so a second agent that starts anyway fails the test.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = Run(ctx, f.cfg)
	if !errors.Is(err, join.ErrLocked) {
		t.Fatalf("second Run = %v", err)
	}
	// The first agent keeps its sockets and keeps working.
	hookAfter, err := os.Stat(f.cfg.HookSocket)
	must(t, err)
	if !os.SameFile(hookBefore, hookAfter) {
		t.Fatal("second agent replaced the hook socket")
	}
	if rep := f.do(api.OpPause); !rep.OK {
		t.Fatalf("pause on the first agent = %+v", rep)
	}
	f.waitPhase(state.Quarantined)
	if !dialable(f.cfg.HookSocket) {
		t.Fatal("hook socket of the first agent no longer accepts")
	}
	f.assertSocketModes()
}

// flakyGPU fails until healed, then reads as g.
type flakyGPU struct {
	g      gpu.GPU
	mu     sync.Mutex
	broken bool
}

func (f *flakyGPU) ok() bool { f.mu.Lock(); defer f.mu.Unlock(); return !f.broken }
func (f *flakyGPU) heal()    { f.mu.Lock(); defer f.mu.Unlock(); f.broken = false }

func (f *flakyGPU) Devices() ([]gpu.Device, error) {
	if !f.ok() {
		return nil, errors.New("nvml gone")
	}
	return f.g.Devices()
}

func (f *flakyGPU) Processes(u string) ([]gpu.Process, error) {
	if !f.ok() {
		return nil, errors.New("nvml gone")
	}
	return f.g.Processes(u)
}

func TestGPUUnreadableAtStartClearsWhenReadable(t *testing.T) {
	f := newFixture(t)
	fg := &flakyGPU{g: f.gpu, broken: true}
	f.cfg.GPU = fg
	f.start()
	st := f.do(api.OpStatus)
	if !slices.Contains(st.Holds, string(state.GPUUnreadable)) {
		t.Fatalf("status = %+v", st)
	}
	fg.heal()
	f.waitPhase(state.Lending)
}

// An admission is marked settled only after the cache holds it, so once
// nothing is in flight the fallback knows the tenant.
func TestSettledOnlyOnceCached(t *testing.T) {
	f := newFixture(t)
	f.cfg.Cached = f.rt.Cached
	f.cfg.ReapInterval = time.Hour
	f.start()
	f.waitPhase(state.Lending)
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	// Listing is slow, so settling races the refresh.
	f.rt.mu.Lock()
	f.rt.listDelay = 100 * time.Millisecond
	f.rt.mu.Unlock()
	f.rt.add(tenantID)
	if rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: tenantID, Namespace: "team", Pod: "p"}); err != nil || !rep.OK {
		t.Fatalf("admit = %+v, %v", rep, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.do(api.OpStatus).Inflight != 0 {
		if time.Now().After(deadline) {
			t.Fatal("admission never settled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !slices.ContainsFunc(f.rt.Cached(), func(c runtime.Container) bool { return c.ID == tenantID }) {
		t.Fatal("settled before the tenant was cached")
	}
}

// A reclaim cut short by shutdown is not a failed verification: the next
// startup verifies again. verify-failed must not be saved.
func TestShutdownDuringReclaimNotVerifyFailed(t *testing.T) {
	f := newFixture(t)
	pidDir := filepath.Join(f.cfg.ProcRoot, "4242")
	must(t, os.MkdirAll(pidDir, 0o755))
	must(t, os.WriteFile(filepath.Join(pidDir, "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-"+tenantID+".scope\n"), 0o644))
	f.gpu.Add("GPU-0", gpu.Process{PID: 4242, UsedBytes: 1 << 30, Compute: true})
	f.rt.add(tenantID)
	f.cfg.VerifyTimeout = time.Minute

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f.cfg) }()
	deadline := time.Now().Add(5 * time.Second)
	for !dialable(f.cfg.OwnerSocket) {
		if time.Now().After(deadline) {
			t.Fatal("owner socket never came up")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.waitPhase(state.Lending)

	c, err := api.Dial(f.cfg.OwnerSocket)
	must(t, err)
	replied := make(chan api.Reply, 1)
	go func() {
		rep, _ := c.Do(api.Request{Op: api.OpReclaim})
		replied <- rep
	}()
	f.waitPhase(state.Reclaiming)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	select {
	case rep := <-replied:
		if rep.OK {
			t.Fatalf("reclaim cut short replied OK: %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reclaim never replied")
	}
	st, err := state.Load(f.cfg.StatePath)
	must(t, err)
	if _, ok := st.Holds[state.VerifyFailed]; ok {
		t.Fatalf("verify-failed saved on shutdown: %+v", st.Holds)
	}
	if _, ok := st.Holds[state.Owner]; !ok {
		t.Fatalf("owner hold lost: %+v", st.Holds)
	}
}

// carried is a file a release build carries.
func carried(name, version, data string) *bundle.File {
	s := sha256.Sum256([]byte(data))
	return &bundle.File{Name: name, Version: version, SHA256: hex.EncodeToString(s[:]), Data: []byte(data)}
}

// TestAgentRefusesMissingHook checks a joined agent never starts k3s while
// the hook the base spec runs is missing, or the spec or a carried file is
// bad. The agent stays up and holds the machine, reclaim still works, and
// k3s starts once the hook is there.
func TestAgentRefusesMissingHook(t *testing.T) {
	for _, c := range []struct {
		name string
		// set breaks the setup and returns what the hold note says and a
		// function that mends it.
		set func(t *testing.T, f *fixture) (string, func())
	}{
		{"hook missing", func(t *testing.T, f *fixture) (string, func()) {
			hook := filepath.Join(t.TempDir(), "scav-hook")
			f.cfg.BaseSpec = writeSpec(t, hook)
			return "hook " + hook + " missing, refusing to start k3s", func() {
				must(t, os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755))
			}
		}},
		{"spec missing", func(t *testing.T, f *fixture) (string, func()) {
			hook := filepath.Join(t.TempDir(), "scav-hook")
			must(t, os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755))
			spec := writeSpec(t, hook)
			f.cfg.BaseSpec = filepath.Join(t.TempDir(), "base-spec.json")
			return "refusing to start k3s", func() { must(t, os.Rename(spec, f.cfg.BaseSpec)) }
		}},
		{"spec without hook", func(t *testing.T, f *fixture) (string, func()) {
			hook := filepath.Join(t.TempDir(), "scav-hook")
			must(t, os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755))
			spec := writeSpec(t, hook)
			f.cfg.BaseSpec = filepath.Join(t.TempDir(), "base-spec.json")
			must(t, os.WriteFile(f.cfg.BaseSpec, []byte(`{"hooks":{}}`), 0o644))
			return "refusing to start k3s", func() { must(t, os.Rename(spec, f.cfg.BaseSpec)) }
		}},
		{"carried hook tampered", func(t *testing.T, f *fixture) (string, func()) {
			f.cfg.BinDir = t.TempDir()
			f.cfg.HookFile = carried("scav-hook", "v0.1.0", "hook")
			hook := filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook")
			must(t, os.MkdirAll(filepath.Dir(hook), 0o755))
			must(t, os.WriteFile(hook, []byte("evil"), 0o755))
			f.cfg.BaseSpec = writeSpec(t, hook)
			return "refusing to start k3s", func() { must(t, os.WriteFile(hook, []byte("hook"), 0o755)) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			nodes(t)
			f := newFixture(t)
			_, record := f.joined()
			note, mend := c.set(t, f)
			f.cfg.Cooldown = 50 * time.Millisecond
			f.rt.add(tenantID)
			stop := f.run()

			rep := f.waitPhase(state.Quarantined)
			if !strings.Contains(fmt.Sprint(rep.Holds), string(state.Hook)) {
				t.Fatalf("holds %v, want %s", rep.Holds, state.Hook)
			}
			st, err := state.Load(f.cfg.StatePath)
			must(t, err)
			if h, ok := st.Holds[state.Hook]; !ok || !strings.Contains(h.Note, note) {
				t.Fatalf("hook hold %+v, want a note with %q", st.Holds, note)
			}
			// Several checks pass and k3s stays down.
			time.Sleep(10 * f.cfg.DNATInterval)
			if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("k3s ran: %v", err)
			}
			// The owner's commands still work.
			if rep := f.do(api.OpReclaim); !rep.OK {
				t.Fatalf("reclaim = %+v", rep)
			}
			if !slices.Contains(f.rt.stopped(), tenantID) {
				t.Fatal("tenant not stopped by reclaim")
			}
			f.do(api.OpRelease)

			mend()
			eventually(t, "k3s once the hook is there", func() bool {
				b, _ := os.ReadFile(record)
				return strings.Contains(string(b), "agent --config")
			})
			f.waitPhase(state.Lending)
			if err := stop(); err != nil {
				t.Fatalf("Run = %v", err)
			}
		})
	}
}

// TestAgentRunsCarriedK3s checks a joined agent extracts the k3s and hook
// it carries and runs that k3s.
func TestAgentRunsCarriedK3s(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	record := filepath.Join(t.TempDir(), "k3s-record")
	f.cfg.K3s = ""
	f.cfg.K3sFile = carried("k3s", "v1.37.3+k3s1", "#!/bin/sh\necho \"$@\" >> "+record+"\nexec sleep 60\n")
	f.cfg.HookFile = carried("scav-hook", "v0.1.0", "#!/bin/sh\n")
	f.cfg.BinDir = t.TempDir()
	f.cfg.BaseSpec = writeSpec(t, filepath.Join(f.cfg.BinDir, "v0.1.0", "scav-hook"))
	f.start()
	eventually(t, "the carried k3s", func() bool {
		b, _ := os.ReadFile(record)
		return strings.Contains(string(b), "agent --config")
	})
	if _, err := os.Stat(filepath.Join(f.cfg.BinDir, "v1.37.3+k3s1", "k3s")); err != nil {
		t.Fatal(err)
	}
}

// recordingServer takes every report, answers it at once and keeps it with
// the time it came.
type recordingServer struct {
	mu   sync.Mutex
	got  []joinproto.Report
	when []time.Time
}

func (s *recordingServer) post(ctx context.Context, body []byte) ([]byte, error) {
	var rep joinproto.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.got = append(s.got, rep)
	s.when = append(s.when, time.Now())
	s.mu.Unlock()
	return []byte("{}"), ctx.Err()
}

// carrying returns when each report naming pod came.
func (s *recordingServer) carrying(pod joinproto.PodRef) []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []time.Time
	for i, r := range s.got {
		if slices.Contains(r.Reclaimed, pod) {
			out = append(out, s.when[i])
		}
	}
	return out
}

// TestRefusedStartIsReported checks a start the hook refuses on a held
// machine puts its pod on a report at once, and only once.
func TestRefusedStartIsReported(t *testing.T) {
	f := newFixture(t)
	nodes(t)
	f.joined()
	writeIdentity(t, f)
	// No periodic report after the first, so the pod can only arrive on
	// the report a refusal sends at once.
	f.cfg.ReportInterval = time.Hour
	srv := &recordingServer{}
	usePost(t, srv.post)
	f.run()
	f.waitPhase(state.Lending)
	if rep := f.do(api.OpPause); !rep.OK {
		t.Fatalf("pause = %+v", rep)
	}

	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	refuse := func(id, uid string) {
		t.Helper()
		rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: id, Namespace: "team", Pod: "p", PodUID: uid})
		if err != nil || rep.OK {
			t.Fatalf("admit while held = %+v, %v", rep, err)
		}
	}
	pod := joinproto.PodRef{Namespace: "team", Name: "p", UID: "uid-1"}
	refused := time.Now()
	refuse("c1", "uid-1")
	eventually(t, "the refused pod on a report", func() bool { return len(srv.carrying(pod)) > 0 })
	if first := srv.carrying(pod)[0]; first.Sub(refused) > 1500*time.Millisecond {
		t.Fatalf("the refused pod was reported %v after the refusal", first.Sub(refused))
	}

	// Past the reporter's 2 s window the pod has left every report. A
	// second refusal of the same pod does not put it back.
	time.Sleep(2500 * time.Millisecond)
	again := time.Now()
	refuse("c2", "uid-1")
	// A start without a pod UID cannot be marked, so it is not reported.
	refuse("c3", "")
	time.Sleep(time.Second)
	for _, at := range srv.carrying(pod) {
		if at.After(again) {
			t.Fatalf("the pod was reported again after its second refusal")
		}
	}
	if got := srv.carrying(joinproto.PodRef{Namespace: "team", Name: "p"}); len(got) != 0 {
		t.Fatalf("a pod without a UID was reported %d times", len(got))
	}
}
