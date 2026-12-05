// Package reclaim gives the machine back to its owner: it waits for container
// starts the gate let through, kills every tenant container with no grace,
// and verifies on the GPU that nothing borrowed is left.
//
// It needs neither the API server nor the kubelet. If the container runtime
// is unreachable, it kills the cached cgroups directly, and verification on
// the GPU still decides.
package reclaim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/runtime"
)

// pollInterval is how often settle and verify poll.
const pollInterval = 20 * time.Millisecond

// Deps is everything Run needs.
type Deps struct {
	Gate    *gate.Gate
	Runtime runtime.Runtime
	// Cached returns the last tenant list the runtime gave, for when it is
	// unreachable. It may be nil.
	Cached func() []runtime.Container
	// Kill kills a cgroup by its path, with the cgroup root already bound.
	// It may be nil, and is never called with an empty path.
	Kill        func(cgroupPath string) error
	GPU         gpu.GPU
	ContainerOf func(pid int) (string, bool, error)
	// Settle bounds the wait for in-flight starts, Verify the wait for a
	// clean card.
	Settle, Verify time.Duration
}

// Result is what a reclaim did. Phases has the keys settle, kill, verify and
// total. Err is set when verification fails or times out.
type Result struct {
	Phases map[string]time.Duration
	Killed []string
	Err    error
}

// Run reclaims the machine. It assumes the caller has already set a hold, so
// the gate is shut.
func Run(ctx context.Context, d Deps) Result {
	r := &run{d: d, known: map[string]bool{}, killed: map[string]bool{}}
	if d.Cached != nil {
		if cached := d.Cached(); cached != nil {
			r.learn(cached)
		}
	}

	phases := map[string]time.Duration{}
	start := time.Now()

	t := time.Now()
	r.settle(ctx)
	phases["settle"] = time.Since(t)

	t = time.Now()
	r.kill(ctx)
	phases["kill"] = time.Since(t)

	t = time.Now()
	err := r.verify(ctx)
	phases["verify"] = time.Since(t)

	phases["total"] = time.Since(start)
	return Result{Phases: phases, Killed: r.killedIDs(), Err: err}
}

type run struct {
	d Deps

	// known holds every tenant container ID seen in this run, from Cached
	// or a successful Tenants. A stopped container stays known, since its
	// processes may linger on the card. determined is false until one of
	// those gave an answer, and then any container on the card counts.
	known      map[string]bool
	determined bool

	mu     sync.Mutex
	killed map[string]bool
}

func (r *run) learn(cs []runtime.Container) {
	r.determined = true
	for _, c := range cs {
		r.known[c.ID] = true
	}
}

func (r *run) markKilled(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.killed[id] = true
}

func (r *run) killedIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.killed))
	for id := range r.killed {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// settle polls the in-flight admissions until each is running or gone, or
// Settle elapses. A timeout is not an error: verification decides.
func (r *run) settle(ctx context.Context) {
	deadline := time.Now().Add(r.d.Settle)
	for {
		r.settleOnce(ctx)
		if len(r.d.Gate.Inflight()) == 0 || !time.Now().Before(deadline) {
			return
		}
		if !sleep(ctx, pollInterval) {
			return
		}
	}
}

func (r *run) settleOnce(ctx context.Context) {
	for _, a := range r.d.Gate.Inflight() {
		running, gone, err := r.d.Runtime.State(ctx, a.ID)
		if err == nil && (running || gone) {
			r.d.Gate.Settled(a.ID)
		}
	}
}

// kill stops every running tenant in parallel. If the runtime cannot list
// them, it kills the cached cgroups instead.
func (r *run) kill(ctx context.Context) {
	tenants, err := r.d.Runtime.Tenants(ctx)
	if err != nil {
		r.killCached()
		return
	}
	r.learn(tenants)
	r.stopAll(ctx, tenants)
}

func (r *run) killCached() {
	if r.d.Cached == nil {
		return
	}
	var wg sync.WaitGroup
	for _, c := range r.d.Cached() {
		wg.Go(func() { r.killCgroup(c) })
	}
	wg.Wait()
}

// killCgroup kills c by its cgroup. A container with no known path is left
// for verification to judge.
func (r *run) killCgroup(c runtime.Container) bool {
	if r.d.Kill == nil || c.CgroupPath == "" {
		return false
	}
	if err := r.d.Kill(c.CgroupPath); err != nil {
		return false
	}
	r.markKilled(c.ID)
	return true
}

func (r *run) stopAll(ctx context.Context, cs []runtime.Container) {
	var wg sync.WaitGroup
	for _, c := range cs {
		wg.Go(func() {
			if err := r.d.Runtime.Stop(ctx, c.ID); err == nil {
				r.markKilled(c.ID)
				return
			}
			r.killCgroup(c)
		})
	}
	wg.Wait()
}

// verify loops until no GPU process belongs to a tenant container and
// nothing is in flight, killing again whenever a running tenant shows up.
// It gives up when Verify elapses.
func (r *run) verify(ctx context.Context) error {
	deadline := time.Now().Add(r.d.Verify)
	for {
		r.settleOnce(ctx)
		if tenants, err := r.d.Runtime.Tenants(ctx); err == nil {
			r.learn(tenants)
			if len(tenants) > 0 {
				r.stopAll(ctx, tenants)
			}
		}

		why := r.dirty()
		if why == nil {
			if n := len(r.d.Gate.Inflight()); n > 0 {
				why = fmt.Errorf("%d container starts still in flight", n)
			}
		}
		if why == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("reclaim: not verified after %v: %w", r.d.Verify, why)
		}
		if !sleep(ctx, pollInterval) {
			return fmt.Errorf("reclaim: not verified: %w", ctx.Err())
		}
	}
}

// dirty returns why the card is not clean yet, or nil. A GPU error is never
// clean.
func (r *run) dirty() error {
	devs, err := r.d.GPU.Devices()
	if err != nil {
		return fmt.Errorf("gpu devices: %w", err)
	}
	for _, dev := range devs {
		procs, err := r.d.GPU.Processes(dev.UUID)
		if err != nil {
			return fmt.Errorf("gpu %s processes: %w", dev.UUID, err)
		}
		for _, p := range procs {
			id, ok, err := r.d.ContainerOf(p.PID)
			if err != nil {
				if vanished(err) {
					continue
				}
				return fmt.Errorf("pid %d on gpu %s: %w", p.PID, dev.UUID, err)
			}
			if !ok {
				continue // not in a container: the owner's
			}
			if !r.determined {
				return fmt.Errorf("pid %d on gpu %s is in container %s and tenants are unknown", p.PID, dev.UUID, id)
			}
			if r.known[id] {
				return fmt.Errorf("pid %d of tenant container %s still on gpu %s", p.PID, id, dev.UUID)
			}
		}
	}
	return nil
}

// vanished reports whether err means the process exited between listing and
// lookup.
func vanished(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
