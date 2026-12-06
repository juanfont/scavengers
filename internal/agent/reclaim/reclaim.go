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
	"log"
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
	// CgroupOf returns the cgroup path of pid, as seen from the cgroup
	// root. Only Orphans uses it. It may be nil.
	CgroupOf func(pid int) (string, error)
	// OnTenants, if set, is called once per run with the tenants found
	// after settle, just before they are killed: the runtime's list, or the
	// cached one when the runtime is unreachable. It must not block.
	OnTenants func([]runtime.Container)
	// Settle bounds the wait for in-flight starts, Verify the wait for a
	// clean card.
	Settle, Verify time.Duration
}

// Result is what a reclaim did. Phases has the keys settle, kill, verify and
// total. Killed lists every container killed, CgroupKilled those killed
// through the cgroup.kill fallback. Err is set when verification fails or
// times out.
type Result struct {
	Phases       map[string]time.Duration
	Killed       []string
	CgroupKilled []string
	Err          error
}

// Run reclaims the machine. It assumes the caller has already set a hold, so
// the gate is shut.
func Run(ctx context.Context, d Deps) Result {
	r := newRun(d)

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
	killed, byCgroup := r.killedIDs()
	return Result{Phases: phases, Killed: killed, CgroupKilled: byCgroup, Err: err}
}

// callTimeout bounds every runtime call, so a hung runtime cannot hold up
// the reclaim. A variable for tests.
var callTimeout = 2 * time.Second

// callCtx returns a context for one runtime call: at most callTimeout, and
// never past deadline when deadline is set.
func callCtx(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	d := time.Now().Add(callTimeout)
	if !deadline.IsZero() && deadline.Before(d) {
		d = deadline
	}
	return context.WithDeadline(ctx, d)
}

type run struct {
	d Deps

	// known holds every tenant container ID seen in this run, from Cached,
	// Tenants or TenantIDs, and paths their cgroup paths. A stopped
	// container stays known, since its processes may linger on the card.
	// determined is false until TenantIDs, which lists tenants in any
	// state, succeeds in this run: until then every container process on
	// the card counts as Scav's.
	known      map[string]bool
	paths      map[string]string
	determined bool

	mu     sync.Mutex
	killed map[string]bool
	// byCgroup holds the containers killed through cgroup.kill.
	byCgroup map[string]bool
}

func newRun(d Deps) *run {
	r := &run{d: d, known: map[string]bool{}, paths: map[string]string{}, killed: map[string]bool{}, byCgroup: map[string]bool{}}
	if d.Cached != nil {
		r.remember(d.Cached())
	}
	return r
}

// remember records containers as tenants, without vouching that the list is
// complete.
func (r *run) remember(cs []runtime.Container) {
	for _, c := range cs {
		r.known[c.ID] = true
		if c.CgroupPath != "" {
			r.paths[c.ID] = c.CgroupPath
		}
	}
}

// classify lists the tenants in any state. On success the tenant set is
// known, so a container process outside it is not Scav's.
func (r *run) classify(ctx context.Context, deadline time.Time) {
	cctx, cancel := callCtx(ctx, deadline)
	defer cancel()
	ids, err := r.d.Runtime.TenantIDs(cctx)
	if err != nil {
		return
	}
	r.determined = true
	for id := range ids {
		r.known[id] = true
	}
}

func (r *run) markKilled(id string, byCgroup bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.killed[id] = true
	if byCgroup {
		r.byCgroup[id] = true
	}
}

// killedIDs returns every container killed, and those killed through
// cgroup.kill, each sorted.
func (r *run) killedIDs() (all, byCgroup []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return sortedKeys(r.killed), sortedKeys(r.byCgroup)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (r *run) tenants(ctx context.Context, deadline time.Time) ([]runtime.Container, error) {
	cctx, cancel := callCtx(ctx, deadline)
	defer cancel()
	return r.d.Runtime.Tenants(cctx)
}

// settle polls the in-flight admissions until each is running or gone, or
// Settle elapses. A timeout is not an error: verification decides.
func (r *run) settle(ctx context.Context) {
	deadline := time.Now().Add(r.d.Settle)
	for {
		r.settleOnce(ctx, deadline)
		if len(r.d.Gate.Inflight()) == 0 || !time.Now().Before(deadline) {
			return
		}
		if !sleep(ctx, pollInterval) {
			return
		}
	}
}

func (r *run) settleOnce(ctx context.Context, deadline time.Time) {
	for _, a := range r.d.Gate.Inflight() {
		cctx, cancel := callCtx(ctx, deadline)
		running, gone, err := r.d.Runtime.State(cctx, a.ID)
		cancel()
		if err == nil && (running || gone) {
			r.d.Gate.Settled(a.ID)
		}
	}
}

// kill stops every running tenant in parallel. If the runtime cannot list
// them, or does not answer in time, it kills the cached cgroups instead.
func (r *run) kill(ctx context.Context) {
	tenants, err := r.tenants(ctx, time.Time{})
	if err != nil {
		var cached []runtime.Container
		if r.d.Cached != nil {
			cached = r.d.Cached()
		}
		r.tell(cached)
		r.killCached(cached)
		return
	}
	r.tell(tenants)
	r.remember(tenants)
	r.classify(ctx, time.Time{})
	r.stopAll(ctx, tenants, time.Time{})
}

// tell hands the tenants about to be killed to OnTenants, with the pod UID
// taken from the cgroup path where the runtime gave none. A panic in the
// callback is logged and the reclaim goes on.
func (r *run) tell(cs []runtime.Container) {
	if r.d.OnTenants == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.Printf("reclaim: tenants callback panicked, reclaim goes on: %v", p)
		}
	}()
	out := make([]runtime.Container, len(cs))
	for i, c := range cs {
		if c.PodUID == "" {
			c.PodUID = runtime.PodUIDFromCgroup(c.CgroupPath)
		}
		out[i] = c
	}
	r.d.OnTenants(out)
}

func (r *run) killCached(cached []runtime.Container) {
	var wg sync.WaitGroup
	for _, c := range cached {
		wg.Go(func() { r.killCgroup(c.ID, c.CgroupPath) })
	}
	wg.Wait()
}

// killCgroup kills a container by its cgroup. A container with no known
// path is left for verification to judge.
func (r *run) killCgroup(id, path string) {
	if r.d.Kill == nil || path == "" {
		return
	}
	if err := r.d.Kill(path); err == nil {
		r.markKilled(id, true)
	}
}

func (r *run) stopAll(ctx context.Context, cs []runtime.Container, deadline time.Time) {
	var wg sync.WaitGroup
	for _, c := range cs {
		wg.Go(func() {
			cctx, cancel := callCtx(ctx, deadline)
			defer cancel()
			if err := r.d.Runtime.Stop(cctx, c.ID); err == nil {
				r.markKilled(c.ID, false)
				return
			}
			r.killCgroup(c.ID, c.CgroupPath)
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
		r.settleOnce(ctx, deadline)
		tenants, terr := r.tenants(ctx, deadline)
		if terr == nil {
			r.remember(tenants)
			r.classify(ctx, deadline)
			if len(tenants) > 0 {
				r.stopAll(ctx, tenants, deadline)
			}
		}

		ids, why := r.dirty()
		if terr != nil && len(ids) > 0 {
			// The runtime is down and tenant pids are still on the card:
			// kill their cgroups again.
			var wg sync.WaitGroup
			for _, id := range ids {
				wg.Go(func() { r.killCgroup(id, r.paths[id]) })
			}
			wg.Wait()
		}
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

// dirty returns why the card is not clean yet, or nil, and the containers
// whose pids count as Scav's. A GPU error, or no device at all, is never
// clean.
func (r *run) dirty() (ids []string, why error) {
	devs, err := r.d.GPU.Devices()
	if err != nil {
		return nil, fmt.Errorf("gpu devices: %w", err)
	}
	if len(devs) == 0 {
		return nil, errors.New("gpu reports no devices")
	}
	seen := map[string]bool{}
	for _, dev := range devs {
		procs, err := r.d.GPU.Processes(dev.UUID)
		if err != nil {
			return ids, fmt.Errorf("gpu %s processes: %w", dev.UUID, err)
		}
		for _, p := range procs {
			id, ok, err := r.d.ContainerOf(p.PID)
			if err != nil {
				if vanished(err) {
					continue
				}
				if why == nil {
					why = fmt.Errorf("pid %d on gpu %s: %w", p.PID, dev.UUID, err)
				}
				continue
			}
			if !ok {
				continue // not in a container: the owner's
			}
			if r.determined && !r.known[id] {
				continue // a container that is not a tenant
			}
			if why == nil {
				if r.determined {
					why = fmt.Errorf("pid %d of tenant container %s still on gpu %s", p.PID, id, dev.UUID)
				} else {
					why = fmt.Errorf("pid %d on gpu %s is in container %s and tenants are unknown", p.PID, dev.UUID, id)
				}
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	return ids, why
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

// Orphans kills every tenant container whose pod UID is not in live, and
// verifies that no process of such a container is left on the GPU, exited
// containers included. A container with no pod UID cannot be matched and
// counts as an orphan. Tenants come from the runtime, which leaves exempt
// namespaces out. Unlike Run it kills nothing else, and it needs the
// runtime: without a tenant list it fails, since the pods to keep cannot be
// told apart. Result.Phases has settle, kill, verify and total.
//
// The gate stays open meanwhile, so a pod bound after the server listed the
// live pods may start. Only the containers picked at the start are killed:
// the running orphans in the first list, and the tenants with a process on
// the card in the first full look at it. A container first seen later is
// left alone, live list or not.
// ErrNoTenantList is Orphans' error when it could not list the tenants. It
// killed nothing then.
var ErrNoTenantList = errors.New("list tenants")

func Orphans(ctx context.Context, d Deps, live map[string]bool) Result {
	r := newRun(d)
	o := &orphanRun{run: r, live: live, uids: map[string]string{}, targets: map[string]bool{}, logged: map[string]bool{}}
	phases := map[string]time.Duration{}
	start := time.Now()
	done := func(err error) Result {
		phases["total"] = time.Since(start)
		killed, byCgroup := r.killedIDs()
		return Result{Phases: phases, Killed: killed, CgroupKilled: byCgroup, Err: err}
	}

	t := time.Now()
	r.settle(ctx)
	phases["settle"] = time.Since(t)

	t = time.Now()
	tenants, err := r.tenants(ctx, time.Time{})
	if err != nil {
		phases["kill"] = time.Since(t)
		return done(fmt.Errorf("%w: %w", ErrNoTenantList, err))
	}
	r.remember(tenants)
	r.stopAll(ctx, o.pick(tenants), time.Time{})
	phases["kill"] = time.Since(t)

	t = time.Now()
	err = o.verify(ctx)
	phases["verify"] = time.Since(t)
	return done(err)
}

type orphanRun struct {
	*run
	live map[string]bool
	// uids holds the pod UID of every tenant in the first list, by
	// container.
	uids map[string]string
	// targets holds the containers to kill. It only grows until captured.
	targets map[string]bool
	// captured is true once the card has been read in full, so every
	// orphan with a process on it is a target.
	captured bool
	// logged holds the containers already logged as having no pod UID.
	logged map[string]bool
}

// orphan reports whether a container of pod uid is to be killed, logging
// once a container with no pod UID.
func (o *orphanRun) orphan(id, uid string) bool {
	if uid == "" {
		if !o.logged[id] {
			o.logged[id] = true
			log.Printf("reconcile: container %.12s has no pod UID, killing it", id)
		}
		return true
	}
	return !o.live[uid]
}

// pick returns the orphans among the first tenant list and makes them
// targets, recording every pod UID, filled in from the cgroup path where
// the runtime gave none.
func (o *orphanRun) pick(cs []runtime.Container) []runtime.Container {
	var out []runtime.Container
	for _, c := range cs {
		if c.PodUID == "" {
			c.PodUID = runtime.PodUIDFromCgroup(c.CgroupPath)
		}
		o.uids[c.ID] = c.PodUID
		if o.orphan(c.ID, c.PodUID) {
			o.targets[c.ID] = true
			out = append(out, c)
		}
	}
	return out
}

// verify loops until no target runs and no process of a target is on the
// GPU. It stops again any target still running, and kills the cgroup of
// any target process on the card. Until the card has been read in full
// once it also takes the tenants in any state, so an exited orphan with a
// process on the card becomes a target. It gives up when Verify elapses.
func (o *orphanRun) verify(ctx context.Context) error {
	deadline := time.Now().Add(o.d.Verify)
	for {
		var why error
		tenants, err := o.tenants(ctx, deadline)
		if err != nil {
			why = fmt.Errorf("list tenants: %w", err)
		} else {
			var left []runtime.Container
			for _, c := range tenants {
				if o.targets[c.ID] {
					left = append(left, c)
				}
			}
			if len(left) > 0 {
				o.remember(left)
				o.stopAll(ctx, left, deadline)
				why = fmt.Errorf("container %.12s still running", left[0].ID)
			}
		}
		w := o.onCard(ctx, deadline)
		if why == nil {
			why = w
		}
		if why == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("orphans not verified after %v: %w", o.d.Verify, why)
		}
		if !sleep(ctx, pollInterval) {
			return fmt.Errorf("orphans not verified: %w", ctx.Err())
		}
	}
}

// onCard kills the cgroup of every target process on the GPU and returns
// why the card is not clean yet, or nil. Before the first full read it
// first makes a target of every tenant in any state with a process on the
// card whose pod is not live. A GPU or runtime error is never clean.
func (o *orphanRun) onCard(ctx context.Context, deadline time.Time) error {
	var tenants map[string]bool
	if !o.captured {
		cctx, cancel := callCtx(ctx, deadline)
		ids, err := o.d.Runtime.TenantIDs(cctx)
		cancel()
		if err != nil {
			return fmt.Errorf("tenants unknown: %w", err)
		}
		tenants = ids
		for id := range o.uids {
			tenants[id] = true
		}
	}
	devs, err := o.d.GPU.Devices()
	if err != nil {
		return fmt.Errorf("gpu devices: %w", err)
	}
	if len(devs) == 0 {
		return errors.New("gpu reports no devices")
	}
	type hit struct {
		pid int
		id  string
		dev string
	}
	var hits []hit
	full := true
	var why error
	for _, dev := range devs {
		procs, err := o.d.GPU.Processes(dev.UUID)
		if err != nil {
			return fmt.Errorf("gpu %s processes: %w", dev.UUID, err)
		}
		for _, p := range procs {
			id, ok, err := o.d.ContainerOf(p.PID)
			switch {
			case err != nil && vanished(err):
				continue
			case err != nil:
				full = false
				if why == nil {
					why = fmt.Errorf("pid %d on gpu %s: %w", p.PID, dev.UUID, err)
				}
				continue
			case !ok:
				continue // the owner's
			}
			hits = append(hits, hit{p.PID, id, dev.UUID})
		}
	}
	if !o.captured {
		for _, h := range hits {
			if !tenants[h.id] || o.targets[h.id] {
				continue
			}
			uid, known := o.uids[h.id]
			if !known || uid == "" {
				uid = runtime.PodUIDFromCgroup(o.cgroupOf(h.pid))
			}
			if o.orphan(h.id, uid) {
				o.targets[h.id] = true
			}
		}
		o.captured = full
	}
	for _, h := range hits {
		if !o.targets[h.id] {
			continue
		}
		path := o.cgroupOf(h.pid)
		if path == "" {
			path = o.paths[h.id]
		}
		o.killCgroup(h.id, path)
		if why == nil {
			why = fmt.Errorf("pid %d of container %.12s still on gpu %s, its pod is not bound here", h.pid, h.id, h.dev)
		}
	}
	return why
}

// cgroupOf returns the cgroup path of pid, or "" if unknown.
func (o *orphanRun) cgroupOf(pid int) string {
	if o.d.CgroupOf == nil {
		return ""
	}
	path, _ := o.d.CgroupOf(pid)
	return path
}
