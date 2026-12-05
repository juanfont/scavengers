package owner

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
	"github.com/juanfont/scavengers/internal/agent/machine"
	"github.com/juanfont/scavengers/internal/agent/state"
)

func fakeProc(pid int) (string, bool, error) {
	if pid >= 1000 {
		return "abc", true, nil
	}
	return "", false, nil
}

func fakeStart(pid int) (uint64, error) { return uint64(pid) * 10, nil }

func TestPollIgnoresContainers(t *testing.T) {
	g := fake.New(gpu.Device{UUID: "u"})
	g.Add("u", gpu.Process{PID: 1000, Compute: true})
	g.Add("u", gpu.Process{PID: 5, Compute: true})
	jobs, err := Poll(g, fakeProc, fakeStart)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0] != (state.HostJob{PID: 5, StartTime: 50}) {
		t.Fatalf("jobs = %+v", jobs)
	}
}

func TestPollSkipsGraphics(t *testing.T) {
	g := fake.New(gpu.Device{UUID: "u"})
	g.Add("u", gpu.Process{PID: 5, Compute: false})
	jobs, err := Poll(g, fakeProc, fakeStart)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("jobs = %+v, err = %v", jobs, err)
	}
}

func TestPollVanishedSkippedOtherErrorsFail(t *testing.T) {
	g := fake.New(gpu.Device{UUID: "u"})
	g.Add("u", gpu.Process{PID: 5, Compute: true})
	gone := func(int) (string, bool, error) { return "", false, fs.ErrNotExist }
	jobs, err := Poll(g, gone, fakeStart)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("jobs = %+v, err = %v", jobs, err)
	}
	bad := func(int) (string, bool, error) { return "", false, errors.New("boom") }
	if _, err := Poll(g, bad, fakeStart); err == nil {
		t.Fatal("want error")
	}
	badStart := func(int) (uint64, error) { return 0, errors.New("boom") }
	if _, err := Poll(g, fakeProc, badStart); err == nil {
		t.Fatal("want error")
	}
	g.FailNext(errors.New("nvml"))
	if _, err := Poll(g, fakeProc, fakeStart); err == nil {
		t.Fatal("want error")
	}
}

type loopFixture struct {
	m       *machine.Machine
	mu      sync.Mutex
	jobs    []state.HostJob
	err     error
	reclaim atomic.Int32
}

func (f *loopFixture) set(jobs []state.HostJob, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs, f.err = jobs, err
}

func (f *loopFixture) poll() ([]state.HostJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jobs, f.err
}

func newLoop(t *testing.T) *loopFixture {
	t.Helper()
	return newLoopWith(t, func(*machine.Machine) {})
}

// newLoopWith runs setup on the machine before the loop starts.
func newLoopWith(t *testing.T, setup func(*machine.Machine)) *loopFixture {
	t.Helper()
	m, err := machine.New(filepath.Join(t.TempDir(), "state.json"), gate.New(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	setup(m)
	m.Start()
	f := &loopFixture{m: m}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Loop(ctx, time.Millisecond, f.poll, m, func() { f.reclaim.Add(1) })
	}()
	t.Cleanup(func() { cancel(); <-done })
	return f
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestLoopReclaimsOnNewHostJob(t *testing.T) {
	f := newLoop(t)
	f.set([]state.HostJob{{PID: 5, StartTime: 1}}, nil)
	waitFor(t, "reclaim", func() bool { return f.reclaim.Load() == 1 })
	if got := f.m.Snapshot().HostJobs; len(got) != 1 || got[0].PID != 5 {
		t.Fatalf("host jobs = %+v", got)
	}
	time.Sleep(20 * time.Millisecond)
	if n := f.reclaim.Load(); n != 1 {
		t.Fatalf("reclaim called %d times", n)
	}
	// Jobs ending does not reclaim, and starts cooldown.
	f.set(nil, nil)
	waitFor(t, "cooldown", func() bool { return f.m.Phase(false) == state.Cooldown })
	if n := f.reclaim.Load(); n != 1 {
		t.Fatalf("reclaim called %d times", n)
	}
}

func TestLoopNVMLErrorHolds(t *testing.T) {
	f := newLoop(t)
	f.set(nil, errors.New("nvml gone"))
	waitFor(t, "hold", func() bool {
		_, ok := f.m.Snapshot().Holds[state.GPUUnreadable]
		return ok
	})
	f.set(nil, nil)
	waitFor(t, "clear", func() bool {
		_, ok := f.m.Snapshot().Holds[state.GPUUnreadable]
		return !ok
	})
}

func TestLoopPIDReuse(t *testing.T) {
	f := newLoop(t)
	f.set([]state.HostJob{{PID: 5, StartTime: 1}}, nil)
	waitFor(t, "first", func() bool { return f.reclaim.Load() == 1 })
	f.set([]state.HostJob{{PID: 5, StartTime: 2}}, nil)
	waitFor(t, "second", func() bool { return f.reclaim.Load() == 2 })
	if got := f.m.Snapshot().HostJobs; len(got) != 1 || got[0].StartTime != 2 {
		t.Fatalf("host jobs = %+v", got)
	}
}

// The poll before the loop starts (the daemon's first poll) may have set
// gpu-unreadable. The loop's first good poll must clear it.
func TestLoopClearsUnreadableHeldBeforeIt(t *testing.T) {
	f := newLoopWith(t, func(m *machine.Machine) {
		if err := m.SetHold(state.GPUUnreadable, "first poll failed"); err != nil {
			t.Fatal(err)
		}
	})
	waitFor(t, "clear", func() bool {
		_, ok := f.m.Snapshot().Holds[state.GPUUnreadable]
		return !ok
	})
	waitFor(t, "lending", func() bool { return f.m.Phase(false) == state.Lending })
}
