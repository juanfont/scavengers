package reclaim

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
	"github.com/juanfont/scavengers/internal/agent/runtime"
)

// fakeRT is an in-memory runtime. A container is running from runningAt on,
// until it is stopped. Stopping a container also removes its pid from the
// GPU, if one is set.
type fakeRT struct {
	mu         sync.Mutex
	ctrs       map[string]*fakeCtr
	tenantsErr error
	stopErr    error
	stops      []string
	stopHook   func(id string) // called outside the lock, before stopping
	gpu        *fake.Fake
}

type fakeCtr struct {
	c         runtime.Container
	runningAt time.Time
	stopped   bool
	pid       int
}

func newFakeRT(g *fake.Fake) *fakeRT {
	return &fakeRT{ctrs: map[string]*fakeCtr{}, gpu: g}
}

func (f *fakeRT) add(id string, runningAt time.Time, pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctrs[id] = &fakeCtr{
		c:         runtime.Container{ID: id, Namespace: "team", Pod: "p-" + id, Name: "c", Running: true, CgroupPath: "/kubepods/" + id},
		runningAt: runningAt,
		pid:       pid,
	}
}

func (f *fakeRT) setRunning(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctrs[id].runningAt = time.Now()
}

func (f *fakeRT) setTenantsErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tenantsErr = err
}

func (f *fakeRT) Tenants(ctx context.Context) ([]runtime.Container, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tenantsErr != nil {
		return nil, f.tenantsErr
	}
	var out []runtime.Container
	now := time.Now()
	for _, c := range f.ctrs {
		if !c.stopped && !now.Before(c.runningAt) {
			out = append(out, c.c)
		}
	}
	return out, nil
}

// TenantIDs lists every container in any state, stopped ones included.
func (f *fakeRT) TenantIDs(ctx context.Context) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tenantsErr != nil {
		return nil, f.tenantsErr
	}
	out := map[string]bool{}
	for id := range f.ctrs {
		out[id] = true
	}
	return out, nil
}

// exit marks a container exited without touching the card, as a tenant
// whose process lingers on the GPU after its container exited.
func (f *fakeRT) exit(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctrs[id].stopped = true
}

func (f *fakeRT) Stop(ctx context.Context, id string) error {
	if f.stopHook != nil {
		f.stopHook(id)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, id)
	if f.stopErr != nil {
		return f.stopErr
	}
	c, ok := f.ctrs[id]
	if !ok {
		return nil
	}
	c.stopped = true
	if c.pid != 0 && f.gpu != nil {
		f.gpu.Remove(c.pid)
	}
	return nil
}

func (f *fakeRT) State(ctx context.Context, id string) (running, gone bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.ctrs[id]
	if !ok || c.stopped {
		return false, true, nil
	}
	return !time.Now().Before(c.runningAt), false, nil
}

func (f *fakeRT) stopped() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.stops)
}

// pids maps a pid to its container, like proc.ContainerOf.
type pids struct {
	mu sync.Mutex
	m  map[int]string
}

func (p *pids) set(pid int, id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[int]string{}
	}
	p.m[pid] = id
}

func (p *pids) containerOf(pid int) (string, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, ok := p.m[pid]
	return id, ok && id != "", nil
}

// brokenGPU fails every call.
type brokenGPU struct{ err error }

func (b brokenGPU) Devices() ([]gpu.Device, error)          { return nil, b.err }
func (b brokenGPU) Processes(string) ([]gpu.Process, error) { return nil, b.err }

const dev = "GPU-0"

func shutGate(t *testing.T, admitted ...string) *gate.Gate {
	t.Helper()
	g := gate.New()
	g.Open()
	for _, id := range admitted {
		if err := g.Admit(gate.Admission{ID: id, Namespace: "team", Pod: "p-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	g.Shut()
	return g
}

func deps(g *gate.Gate, rt runtime.Runtime, card gpu.GPU, p *pids) Deps {
	return Deps{
		Gate:        g,
		Runtime:     rt,
		Cached:      func() []runtime.Container { return nil },
		Kill:        func(string) error { return nil },
		GPU:         card,
		ContainerOf: p.containerOf,
		Settle:      2 * time.Second,
		Verify:      300 * time.Millisecond,
	}
}

func checkPhases(t *testing.T, r Result) {
	t.Helper()
	for _, k := range []string{"settle", "kill", "verify", "total"} {
		if _, ok := r.Phases[k]; !ok {
			t.Errorf("phase %q missing: %v", k, r.Phases)
		}
	}
	if len(r.Phases) != 4 {
		t.Errorf("phases = %v", r.Phases)
	}
}

func TestSettleWaitsForInflight(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Now().Add(300*time.Millisecond), 100)
	card.Add(dev, gpu.Process{PID: 100, Compute: true})
	p := &pids{}
	p.set(100, "a")
	g := shutGate(t, "a")

	r := Run(context.Background(), deps(g, rt, card, p))
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	if r.Phases["settle"] < 300*time.Millisecond {
		t.Fatalf("settle = %v, want >= 300ms", r.Phases["settle"])
	}
	if !slices.Equal(r.Killed, []string{"a"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
	if len(g.Inflight()) != 0 {
		t.Fatalf("inflight = %v", g.Inflight())
	}
	checkPhases(t, r)
}

func TestSettleTimeoutIsNotAnError(t *testing.T) {
	// The start never shows up running within Settle. Verification keeps
	// polling it, and it settles once it runs, then gets killed.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Now().Add(150*time.Millisecond), 0)
	g := shutGate(t, "a")
	d := deps(g, rt, card, &pids{})
	d.Settle = 50 * time.Millisecond
	d.Verify = time.Second

	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	if !slices.Equal(r.Killed, []string{"a"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
}

func TestInflightNeverSettlingFailsVerify(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Now().Add(time.Hour), 0)
	g := shutGate(t, "a")
	d := deps(g, rt, card, &pids{})
	d.Settle = 40 * time.Millisecond
	d.Verify = 100 * time.Millisecond

	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("want error while a start is still in flight")
	}
}

func TestKillHasNoGrace(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	ids := []string{"a", "b", "c", "d"}
	for i, id := range ids {
		rt.add(id, time.Time{}, 200+i)
		card.Add(dev, gpu.Process{PID: 200 + i, Compute: true})
	}
	p := &pids{}
	for i, id := range ids {
		p.set(200+i, id)
	}

	// Every Stop waits until all of them have started: this passes only if
	// they are issued in parallel, with nothing waiting in between.
	var wg sync.WaitGroup
	wg.Add(len(ids))
	rt.stopHook = func(string) {
		wg.Done()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("stops are not issued in parallel")
		}
	}

	r := Run(context.Background(), deps(shutGate(t), rt, card, p))
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	got := rt.stopped()
	slices.Sort(got)
	if !slices.Equal(got, ids) {
		t.Fatalf("stopped = %v", got)
	}
	killed := slices.Clone(r.Killed)
	slices.Sort(killed)
	if !slices.Equal(killed, ids) {
		t.Fatalf("killed = %v", r.Killed)
	}
	if len(r.CgroupKilled) != 0 {
		t.Fatalf("killed by cgroup.kill with the runtime up = %v", r.CgroupKilled)
	}
	if r.Phases["kill"] > 500*time.Millisecond {
		t.Fatalf("kill took %v", r.Phases["kill"])
	}
	checkPhases(t, r)
}

func TestRuntimeDownFallsBackToCgroupKill(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("containerd: connection refused"))
	card.Add(dev, gpu.Process{PID: 300, Compute: true})
	card.Add(dev, gpu.Process{PID: 4242, Compute: true}) // the owner
	p := &pids{}
	p.set(300, "a")

	cached := []runtime.Container{
		{ID: "a", CgroupPath: "/kubepods/a", Running: true},
		{ID: "b", CgroupPath: "/kubepods/b", Running: true},
		{ID: "nopath", Running: true},
	}
	var mu sync.Mutex
	var killed []string
	d := deps(shutGate(t), rt, card, p)
	d.Cached = func() []runtime.Container { return slices.Clone(cached) }
	d.Kill = func(path string) error {
		mu.Lock()
		defer mu.Unlock()
		if path == "" {
			t.Error("Kill called with an empty path")
		}
		killed = append(killed, path)
		if path == "/kubepods/a" {
			card.Remove(300)
		}
		return nil
	}

	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	mu.Lock()
	got := slices.Clone(killed)
	mu.Unlock()
	slices.Sort(got)
	if !slices.Equal(got, []string{"/kubepods/a", "/kubepods/b"}) {
		t.Fatalf("cgroup kills = %v", got)
	}
	k := slices.Clone(r.Killed)
	slices.Sort(k)
	if !slices.Equal(k, []string{"a", "b"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
	if !slices.Equal(r.CgroupKilled, []string{"a", "b"}) {
		t.Fatalf("killed by cgroup.kill = %v", r.CgroupKilled)
	}
	if len(rt.stopped()) != 0 {
		t.Fatalf("Stop called with the runtime down: %v", rt.stopped())
	}
	checkPhases(t, r)
}

func TestRuntimeDownVerificationStillRuns(t *testing.T) {
	// cgroup.kill did not clear the card: verification must catch it.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("down"))
	card.Add(dev, gpu.Process{PID: 300, Compute: true})
	p := &pids{}
	p.set(300, "a")
	d := deps(shutGate(t), rt, card, p)
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", CgroupPath: "/kubepods/a"}}
	}
	d.Verify = 100 * time.Millisecond

	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("want error: a tenant pid is still on the card")
	}
}

func TestUnknownContainerFailsClosed(t *testing.T) {
	// Runtime down and no cache: any container pid on the card counts.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("down"))
	card.Add(dev, gpu.Process{PID: 300, Compute: true})
	p := &pids{}
	p.set(300, "mystery")
	d := deps(shutGate(t), rt, card, p)
	d.Verify = 100 * time.Millisecond

	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("want error: unknown container on the card")
	}
}

func TestVerifyIgnoresOwnerProcesses(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	card.Add(dev, gpu.Process{PID: 4242, UsedBytes: 8 << 30, Compute: true})
	rt := newFakeRT(card)

	r := Run(context.Background(), deps(shutGate(t), rt, card, &pids{}))
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	if len(r.Killed) != 0 {
		t.Fatalf("killed = %v", r.Killed)
	}
	checkPhases(t, r)
}

func TestVerifyIgnoresNonTenantContainers(t *testing.T) {
	// A container the runtime does not list as a tenant (an exempt one, say)
	// is not Scav's once the tenant list is known.
	card := fake.New(gpu.Device{UUID: dev})
	card.Add(dev, gpu.Process{PID: 500, Compute: true})
	p := &pids{}
	p.set(500, "system")
	rt := newFakeRT(card)

	if r := Run(context.Background(), deps(shutGate(t), rt, card, p)); r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
}

func TestVerifyIgnoresVanishedPid(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	card.Add(dev, gpu.Process{PID: 600, Compute: true})
	card.Add(dev, gpu.Process{PID: 601, Compute: true})
	d := deps(shutGate(t), newFakeRT(card), card, &pids{})
	d.ContainerOf = func(pid int) (string, bool, error) {
		if pid == 600 {
			return "", false, &os.PathError{Op: "open", Path: "/proc/600/cgroup", Err: syscall.ENOENT}
		}
		return "", false, syscall.ESRCH
	}

	if r := Run(context.Background(), d); r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
}

func TestVerifyFailsOnScavProcess(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Time{}, 0) // stopping it leaves the pid on the card
	card.Add(dev, gpu.Process{PID: 700, Compute: true})
	p := &pids{}
	p.set(700, "a")
	d := deps(shutGate(t), rt, card, p)
	d.Verify = 150 * time.Millisecond

	start := time.Now()
	r := Run(context.Background(), d)
	if r.Err == nil {
		t.Fatal("want error: tenant pid stayed on the card")
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatalf("gave up before Verify elapsed")
	}
	checkPhases(t, r)
}

func TestVerifyPassesOnceScavProcessLeaves(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Time{}, 0)
	card.Add(dev, gpu.Process{PID: 700, Compute: true})
	p := &pids{}
	p.set(700, "a")
	go func() {
		time.Sleep(100 * time.Millisecond)
		card.Remove(700)
	}()
	d := deps(shutGate(t), rt, card, p)
	d.Verify = time.Second

	if r := Run(context.Background(), d); r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
}

func TestVerifyKillsLateTenant(t *testing.T) {
	// An admitted start outlives Settle and comes up running during
	// verification, with a pid on the card: it is killed then.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("late", time.Now().Add(time.Hour), 800)
	p := &pids{}
	p.set(800, "late")
	go func() {
		// The pid is on the card before the container reports running,
		// so the first Stop always finds it.
		time.Sleep(120 * time.Millisecond)
		card.Add(dev, gpu.Process{PID: 800, Compute: true})
		rt.setRunning("late")
	}()
	d := deps(shutGate(t, "late"), rt, card, p)
	d.Settle = 30 * time.Millisecond
	d.Verify = time.Second

	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	if !slices.Equal(r.Killed, []string{"late"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
}

func TestVerifyKillsReappearingTenant(t *testing.T) {
	// The first Stop does nothing: the tenant is still running on the next
	// round and is stopped again.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Time{}, 900)
	card.Add(dev, gpu.Process{PID: 900, Compute: true})
	p := &pids{}
	p.set(900, "a")
	var mu sync.Mutex
	first := true
	rt.stopHook = func(string) {
		mu.Lock()
		defer mu.Unlock()
		if first {
			first = false
			rt.mu.Lock()
			rt.stopErr = errors.New("transient")
			rt.mu.Unlock()
			return
		}
		rt.mu.Lock()
		rt.stopErr = nil
		rt.mu.Unlock()
	}
	d := deps(shutGate(t), rt, card, p)
	d.Kill = nil
	d.Verify = time.Second

	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	if n := len(rt.stopped()); n < 2 {
		t.Fatalf("stops = %d, want a second one", n)
	}
	if !slices.Equal(r.Killed, []string{"a"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
}

func TestNVMLErrorFailsVerify(t *testing.T) {
	rt := newFakeRT(nil)
	d := deps(shutGate(t), rt, brokenGPU{err: errors.New("nvml: unknown error")}, &pids{})
	d.Verify = 100 * time.Millisecond

	r := Run(context.Background(), d)
	if r.Err == nil {
		t.Fatal("GPU errors must never read as idle")
	}
	checkPhases(t, r)
}

func TestTransientNVMLErrorRetries(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	card.FailNext(errors.New("nvml: busy"))
	d := deps(shutGate(t), newFakeRT(card), card, &pids{})

	if r := Run(context.Background(), d); r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := deps(shutGate(t), newFakeRT(nil), brokenGPU{err: errors.New("x")}, &pids{})
	d.Verify = time.Hour
	start := time.Now()
	r := Run(ctx, d)
	if r.Err == nil {
		t.Fatal("want error")
	}
	if time.Since(start) > time.Second {
		t.Fatal("ignored the context")
	}
}

func TestStopErrorFallsBackToCgroupKill(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.stopErr = errors.New("stop failed")
	rt.add("a", time.Time{}, 0)
	var mu sync.Mutex
	var paths []string
	d := deps(shutGate(t), rt, card, &pids{})
	d.Kill = func(path string) error {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, path)
		return nil
	}

	r := Run(context.Background(), d)
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 || paths[0] != "/kubepods/a" {
		t.Fatalf("cgroup kills = %v", paths)
	}
	if !slices.Contains(r.Killed, "a") {
		t.Fatalf("killed = %v", r.Killed)
	}
}

// hungRT never answers: every call blocks until its context is done.
type hungRT struct{}

func (hungRT) Tenants(ctx context.Context) ([]runtime.Container, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hungRT) TenantIDs(ctx context.Context) (map[string]bool, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hungRT) Stop(ctx context.Context, id string) error {
	<-ctx.Done()
	return ctx.Err()
}

func (hungRT) State(ctx context.Context, id string) (bool, bool, error) {
	<-ctx.Done()
	return false, false, ctx.Err()
}

func TestHungRuntimeFallsBackToCgroupKill(t *testing.T) {
	old := callTimeout
	callTimeout = 50 * time.Millisecond
	t.Cleanup(func() { callTimeout = old })

	card := fake.New(gpu.Device{UUID: dev})
	card.Add(dev, gpu.Process{PID: 300, Compute: true})
	p := &pids{}
	p.set(300, "a")
	var mu sync.Mutex
	var paths []string
	d := deps(shutGate(t), hungRT{}, card, p)
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", CgroupPath: "/kubepods/a"}}
	}
	d.Kill = func(path string) error {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, path)
		card.Remove(300)
		return nil
	}
	d.Verify = 300 * time.Millisecond

	start := time.Now()
	r := Run(context.Background(), d)
	if el := time.Since(start); el > d.Verify+300*time.Millisecond {
		t.Fatalf("took %v with a hung runtime", el)
	}
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 || paths[0] != "/kubepods/a" {
		t.Fatalf("cgroup kills = %v", paths)
	}
	if !slices.Equal(r.Killed, []string{"a"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
}

func TestHungRuntimeVerifyKeepsDeadline(t *testing.T) {
	// With the default 2 s call timeout, longer than Verify, runtime calls
	// must still stop at the verify deadline.
	card := fake.New(gpu.Device{UUID: dev})
	card.Add(dev, gpu.Process{PID: 300, Compute: true})
	p := &pids{}
	p.set(300, "a")
	d := deps(shutGate(t), hungRT{}, card, p)
	d.Verify = 100 * time.Millisecond

	old := callTimeout
	t.Cleanup(func() { callTimeout = old })
	r := newRun(d)
	callTimeout = 50 * time.Millisecond // only so the kill phase is quick
	r.kill(context.Background())
	callTimeout = old

	start := time.Now()
	err := r.verify(context.Background())
	if el := time.Since(start); el > d.Verify+300*time.Millisecond {
		t.Fatalf("verify took %v, Verify is %v", el, d.Verify)
	}
	if err == nil {
		t.Fatal("want error: an unknown container pid is on the card")
	}
}

func TestUncachedContainerFailsWhileRuntimeDown(t *testing.T) {
	// The cache knows A; a pid of B is on the card. Without a successful
	// Tenants, B counts as Scav's.
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("down"))
	card.Add(dev, gpu.Process{PID: 310, Compute: true})
	p := &pids{}
	p.set(310, "b")
	d := deps(shutGate(t), rt, card, p)
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", CgroupPath: "/kubepods/a"}}
	}
	d.Verify = 100 * time.Millisecond

	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("want error: container b is on the card and tenants are unknown")
	}
}

func TestNoDevicesFailsVerify(t *testing.T) {
	d := deps(shutGate(t), newFakeRT(nil), fake.New(), &pids{})
	d.Verify = 100 * time.Millisecond

	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("zero devices must not read as idle")
	}
}

func TestRuntimeDownRetriesCgroupKill(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("down"))
	card.Add(dev, gpu.Process{PID: 320, Compute: true})
	p := &pids{}
	p.set(320, "a")
	var mu sync.Mutex
	calls := 0
	d := deps(shutGate(t), rt, card, p)
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", CgroupPath: "/kubepods/a"}}
	}
	d.Kill = func(path string) error {
		mu.Lock()
		defer mu.Unlock()
		if path != "/kubepods/a" {
			t.Errorf("Kill(%q)", path)
		}
		calls++
		if calls == 1 {
			return errors.New("cgroup.kill: busy")
		}
		card.Remove(320)
		return nil
	}
	d.Verify = time.Second

	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls < 2 {
		t.Fatalf("Kill calls = %d, want a retry", calls)
	}
	if !slices.Equal(r.Killed, []string{"a"}) {
		t.Fatalf("killed = %v", r.Killed)
	}
}

// An exited tenant is not in the running list, but its pid still on the
// card is Scav's: verification fails until it is gone.
func TestExitedTenantStillOnCardIsScavs(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Time{}, 0)
	rt.exit("a")
	card.Add(dev, gpu.Process{PID: 800, Compute: true})
	p := &pids{}
	p.set(800, "a")
	d := deps(shutGate(t), rt, card, p)
	d.Verify = 150 * time.Millisecond
	if r := Run(context.Background(), d); r.Err == nil {
		t.Fatal("verified with an exited tenant's pid on the card")
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		card.Remove(800)
	}()
	d.Verify = time.Second
	if r := Run(context.Background(), d); r.Err != nil {
		t.Fatalf("after the pid left: %v", r.Err)
	}
}

func TestOnTenantsBeforeKill(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.add("a", time.Now(), 0)
	rt.add("b", time.Now(), 0)
	var mu sync.Mutex
	var seen []runtime.Container
	calls, stopsAtCall := 0, -1
	d := deps(shutGate(t), rt, card, &pids{})
	d.OnTenants = func(cs []runtime.Container) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		seen = slices.Clone(cs)
		stopsAtCall = len(rt.stopped())
	}
	r := Run(context.Background(), d)
	if r.Err != nil {
		t.Fatalf("err = %v", r.Err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("OnTenants called %d times", calls)
	}
	if stopsAtCall != 0 {
		t.Fatalf("%d stops before OnTenants", stopsAtCall)
	}
	var ids []string
	for _, c := range seen {
		ids = append(ids, c.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"a", "b"}) {
		t.Fatalf("OnTenants saw %v", ids)
	}
}

func TestOnTenantsBeforeCgroupKill(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("containerd: connection refused"))
	var mu sync.Mutex
	var seen []runtime.Container
	kills := 0
	killsAtCall := -1
	d := deps(shutGate(t), rt, card, &pids{})
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", Namespace: "team", Pod: "p-a", Running: true,
			CgroupPath: "/kubepods/besteffort/pod11111111-2222-3333-4444-555555555555/a"}}
	}
	d.Kill = func(string) error { mu.Lock(); defer mu.Unlock(); kills++; return nil }
	d.OnTenants = func(cs []runtime.Container) {
		mu.Lock()
		defer mu.Unlock()
		seen = slices.Clone(cs)
		killsAtCall = kills
	}
	Run(context.Background(), d)
	mu.Lock()
	defer mu.Unlock()
	if killsAtCall != 0 {
		t.Fatalf("%d cgroup kills before OnTenants", killsAtCall)
	}
	if len(seen) != 1 || seen[0].ID != "a" || seen[0].PodUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("OnTenants saw %+v", seen)
	}
}

func TestOnTenantsPanicKeepsResult(t *testing.T) {
	run := func(onTenants func([]runtime.Container)) Result {
		card := fake.New(gpu.Device{UUID: dev})
		rt := newFakeRT(card)
		rt.add("a", time.Now(), 0)
		d := deps(shutGate(t), rt, card, &pids{})
		d.OnTenants = onTenants
		return Run(context.Background(), d)
	}
	want := run(nil)
	got := run(func([]runtime.Container) { panic("callback bug") })
	if !slices.Equal(got.Killed, want.Killed) || !slices.Equal(got.CgroupKilled, want.CgroupKilled) || (got.Err == nil) != (want.Err == nil) {
		t.Fatalf("with a panicking callback %+v, without %+v", got, want)
	}
	if !slices.Equal(got.Killed, []string{"a"}) {
		t.Fatalf("killed %v", got.Killed)
	}
}

func TestOnTenantsPanicOnCachedPath(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("containerd: connection refused"))
	var mu sync.Mutex
	var killed []string
	d := deps(shutGate(t), rt, card, &pids{})
	d.Cached = func() []runtime.Container {
		return []runtime.Container{{ID: "a", Namespace: "team", Pod: "p-a", Running: true, CgroupPath: "/kubepods/a"}}
	}
	d.Kill = func(p string) error { mu.Lock(); defer mu.Unlock(); killed = append(killed, p); return nil }
	d.OnTenants = func([]runtime.Container) { panic("callback bug") }
	r := Run(context.Background(), d)
	mu.Lock()
	defer mu.Unlock()
	if r.Err != nil || !slices.Equal(killed, []string{"/kubepods/a"}) || !slices.Equal(r.CgroupKilled, []string{"a"}) {
		t.Fatalf("err %v, cgroup kills %v, result %+v", r.Err, killed, r)
	}
}

func (f *fakeRT) setUID(id, uid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctrs[id].c.PodUID = uid
}

// cgroups maps a pid to its cgroup path, like proc.CgroupPath, and kills a
// cgroup by taking its pids off the card.
type cgroups struct {
	mu     sync.Mutex
	paths  map[int]string
	card   *fake.Fake
	killed []string
}

func (c *cgroups) set(pid int, path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paths == nil {
		c.paths = map[int]string{}
	}
	c.paths[pid] = path
}

func (c *cgroups) of(pid int) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.paths[pid]
	if !ok {
		return "", os.ErrNotExist
	}
	return p, nil
}

func (c *cgroups) kill(path string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.killed = append(c.killed, path)
	for pid, p := range c.paths {
		if p == path && c.card != nil {
			c.card.Remove(pid)
		}
	}
	return nil
}

func (c *cgroups) killedPaths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.killed)
}

func orphanDeps(rt runtime.Runtime, card gpu.GPU, p *pids, cg *cgroups) Deps {
	d := deps(gate.New(), rt, card, p)
	d.CgroupOf = cg.of
	d.Kill = cg.kill
	return d
}

func TestOrphansKillsOnlyOrphans(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	past := time.Now().Add(-time.Second)
	rt.add("live", past, 10)
	rt.setUID("live", "uid-live")
	rt.add("gone", past, 11)
	rt.setUID("gone", "uid-gone")
	rt.add("nouid", past, 12)
	for pid, id := range map[int]string{10: "live", 11: "gone", 12: "nouid"} {
		p.set(pid, id)
		card.Add(dev, gpu.Process{PID: pid, Compute: true})
	}
	res := Orphans(context.Background(), orphanDeps(rt, card, p, &cgroups{card: card}), map[string]bool{"uid-live": true})
	if res.Err != nil {
		t.Fatalf("err = %v", res.Err)
	}
	if !slices.Equal(res.Killed, []string{"gone", "nouid"}) {
		t.Fatalf("killed %v, want gone and nouid", res.Killed)
	}
	if slices.Contains(rt.stopped(), "live") {
		t.Fatal("live container stopped")
	}
}

// TestOrphansKillsExitedOnCard checks a process left on the card by an
// exited tenant container whose pod is not live is killed through its
// cgroup, while one whose pod is live, and a container that is not a
// tenant, are left alone.
func TestOrphansKillsExitedOnCard(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	cg := &cgroups{card: card}
	past := time.Now().Add(-time.Second)
	rt.add("gone", past, 0)
	rt.exit("gone")
	rt.add("live", past, 0)
	rt.exit("live")
	for pid, c := range map[int][2]string{
		11: {"gone", "/kubepods/podaaaa-1111/gone"},
		10: {"live", "/kubepods/podbbbb-2222/live"},
		12: {"system", "/kubepods/podcccc-3333/system"},
	} {
		p.set(pid, c[0])
		cg.set(pid, c[1])
		card.Add(dev, gpu.Process{PID: pid, Compute: true})
	}
	res := Orphans(context.Background(), orphanDeps(rt, card, p, cg), map[string]bool{"bbbb-2222": true})
	if res.Err != nil {
		t.Fatalf("err = %v", res.Err)
	}
	if got := cg.killedPaths(); !slices.Equal(got, []string{"/kubepods/podaaaa-1111/gone"}) {
		t.Fatalf("killed cgroups %v, want only the orphan's", got)
	}
}

func TestOrphansExitedStaysOnCardFails(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	cg := &cgroups{}
	rt.add("gone", time.Now().Add(-time.Second), 0)
	rt.exit("gone")
	p.set(11, "gone")
	cg.set(11, "/kubepods/podaaaa-1111/gone")
	card.Add(dev, gpu.Process{PID: 11, Compute: true})
	res := Orphans(context.Background(), orphanDeps(rt, card, p, cg), map[string]bool{})
	if res.Err == nil {
		t.Fatal("verified with an orphan pid on the card")
	}
	if len(cg.killedPaths()) == 0 {
		t.Fatal("orphan cgroup never killed")
	}
}

func TestOrphansVerifyFails(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	rt.add("gone", time.Now().Add(-time.Second), 0)
	rt.setUID("gone", "uid-gone")
	// The pid lingers on the card after the stop.
	p.set(11, "gone")
	card.Add(dev, gpu.Process{PID: 11, Compute: true})
	res := Orphans(context.Background(), orphanDeps(rt, card, p, &cgroups{}), map[string]bool{})
	if res.Err == nil {
		t.Fatal("verified with an orphan pid on the card")
	}
}

func TestOrphansIgnoresLiveOnCard(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	rt.add("live", time.Now().Add(-time.Second), 10)
	rt.setUID("live", "uid-live")
	p.set(10, "live")
	card.Add(dev, gpu.Process{PID: 10, Compute: true})
	res := Orphans(context.Background(), orphanDeps(rt, card, p, &cgroups{card: card}), map[string]bool{"uid-live": true})
	if res.Err != nil || len(res.Killed) != 0 {
		t.Fatalf("result %+v, want nothing killed and no error", res)
	}
}

func TestOrphansFailWithoutRuntime(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	rt.setTenantsErr(errors.New("down"))
	res := Orphans(context.Background(), orphanDeps(rt, card, &pids{}, &cgroups{}), map[string]bool{})
	if !errors.Is(res.Err, ErrNoTenantList) || len(res.Killed) != 0 {
		t.Fatalf("result %+v, want ErrNoTenantList and nothing killed", res)
	}
}

func TestOrphansFailOnGPUError(t *testing.T) {
	rt := newFakeRT(nil)
	res := Orphans(context.Background(), orphanDeps(rt, brokenGPU{errors.New("nvml")}, &pids{}, &cgroups{}), map[string]bool{})
	if res.Err == nil {
		t.Fatal("verified with an unreadable gpu")
	}
}

// TestOrphansLeavesLateTenant checks a tenant first seen during verify is
// left alone even though its pod is not in live: it may have been bound
// after the server listed the live pods, and the gate is open.
func TestOrphansLeavesLateTenant(t *testing.T) {
	card := fake.New(gpu.Device{UUID: dev})
	rt := newFakeRT(card)
	p := &pids{}
	cg := &cgroups{}
	// The orphan's pid lingers on the card for 150 ms after its stop, so
	// verify keeps looping.
	rt.add("gone", time.Now().Add(-time.Second), 0)
	rt.setUID("gone", "uid-gone")
	p.set(11, "gone")
	card.Add(dev, gpu.Process{PID: 11, Compute: true})
	// The late tenant starts 50 ms in, with its pid on the card.
	rt.add("late", time.Now().Add(50*time.Millisecond), 0)
	rt.setUID("late", "uid-late")
	p.set(13, "late")
	cg.set(13, "/kubepods/podeeee-5555/late")
	go func() {
		time.Sleep(50 * time.Millisecond)
		card.Add(dev, gpu.Process{PID: 13, Compute: true})
		time.Sleep(100 * time.Millisecond)
		card.Remove(11)
	}()
	d := orphanDeps(rt, card, p, cg)
	d.Verify = time.Second
	res := Orphans(context.Background(), d, map[string]bool{})
	if res.Err != nil {
		t.Fatalf("err = %v", res.Err)
	}
	if !slices.Equal(res.Killed, []string{"gone"}) {
		t.Fatalf("killed %v, want only the orphan", res.Killed)
	}
	if slices.Contains(rt.stopped(), "late") || slices.Contains(cg.killedPaths(), "/kubepods/podeeee-5555/late") {
		t.Fatalf("late tenant touched: stops %v, cgroups %v", rt.stopped(), cg.killedPaths())
	}
}
