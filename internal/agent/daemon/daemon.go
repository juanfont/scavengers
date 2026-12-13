// Package daemon wires the agent together: the machine and its gate, the
// hook and owner sockets, reclaim, the owner loop, and the loops that keep
// the gate honest.
//
// Startup order matters. The gate is shut from the start, and tenants left
// over from before a restart are killed and verified gone before either
// socket accepts. The gate opens last, when Machine.Start is called. On a
// machine that has joined, the tailnet node, the forwarder, the DNAT rule
// and the k3s agent start just before that. The gate waits for the first
// DNAT check, which iptables bounds at about 20 s, and for nothing else.
//
// The runtime's tenant cache is what reclaim falls back on when containerd
// is unreachable: it kills the cached cgroups. The reaper loop refreshes
// the cache every second whatever the gate state, and the settle loop
// refreshes it once an admitted start is seen running, before marking it
// settled. Refreshes are serialised, so the cache always holds the latest
// list. A tenant is cached about 200 ms (the settle interval) after it
// starts, plus one container list, plus waiting out a refresh already
// under way; each list is bounded by 2 s, so the worst case is a few
// seconds and the usual one well under a second. A container started
// within that window before containerd dies is unknown to the fallback;
// verification then sees its process on the card and the reclaim fails
// closed, holding the machine with verify-failed.
//
// An update from the server ends Run with ErrUpdated once the new scav, its
// hook and the base spec are in place. The gate shuts with the process: the
// hook refuses every start while no agent answers its socket.
package daemon

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/exempt"
	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/machine"
	"github.com/juanfont/scavengers/internal/agent/nriplugin"
	"github.com/juanfont/scavengers/internal/agent/owner"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/podns"
	"github.com/juanfont/scavengers/internal/agent/proc"
	"github.com/juanfont/scavengers/internal/agent/reclaim"
	"github.com/juanfont/scavengers/internal/agent/report"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/agent/statelock"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/version"
)

// OwnerGroup is the group that may use the owner socket.
const OwnerGroup = "scav"

// callTimeout bounds each runtime call made outside a reclaim.
const callTimeout = 2 * time.Second

// afterReclaim, when set, is called with the result of every reclaim. For
// tests.
var afterReclaim func(reclaim.Result)

// Config is everything Run needs. Zero values take the defaults noted.
type Config struct {
	StatePath, HookSocket, OwnerSocket, CRISocket, NRISocket string
	// ProcRoot defaults to /proc, CgroupRoot to /sys/fs/cgroup.
	ProcRoot, CgroupRoot string
	// Exempt defaults to exempt.Default().
	Exempt map[string]bool
	GPU    gpu.GPU
	// Clock defaults to time.Now.
	Clock func() time.Time
	// DriverCheck reports a kernel and userspace driver mismatch. Nil
	// disables the check.
	DriverCheck func() (bool, error)

	// Runtime overrides the CRI client Run would build from CRISocket.
	// Cached goes with it and may be nil.
	Runtime runtime.Runtime
	Cached  func() []runtime.Container

	// Loop intervals. Defaults: owner poll 2 s, settle 200 ms, reaper 1 s,
	// tick 1 s, driver check 30 s.
	OwnerInterval, SettleInterval, ReapInterval, TickInterval, DriverInterval time.Duration
	// Reclaim timeouts. Defaults: settle 10 s, verify 15 s.
	SettleTimeout, VerifyTimeout time.Duration

	// A joined machine. JoinPath is join.json, default join.json next to
	// StatePath; without it none of the rest is used. TailnetDir defaults to
	// tailnet next to StatePath, K3sConfig to k3s-agent.yaml next to it, K3s
	// to the extracted K3sFile or else join.DefaultK3s, ForwardAddr to
	// 127.0.0.1:16443, Iptables to dnat.Exec, and DNATInterval, how often
	// the rule is checked, to 30 s.
	JoinPath, TailnetDir, K3s, K3sConfig, ForwardAddr string
	Iptables                                          dnat.Iptables
	// PodFW installs the tenant pod firewall, default podfw.Exec. It is
	// retried every DNATInterval.
	PodFW        podfw.Runner
	DNATInterval time.Duration
	// The pod DNS forwarder. ResolvConf is what kubelet hands pods, default
	// podns.ResolvConfPath. PodNSPort is the port on the bridge gateway,
	// default 53. UpstreamFiles are read for the host's resolvers, default
	// podns.DefaultUpstreamFiles. The forwarder is retried every
	// DNATInterval.
	ResolvConf    string
	PodNSPort     int
	UpstreamFiles []string
	// IdentityPath is the incarnation key that signs reports, default
	// identity next to StatePath. ReportInterval is the time between
	// reports, default 5 s.
	IdentityPath   string
	ReportInterval time.Duration
	// UnreconciledAfter is how long a joined machine goes without an
	// answer from the server before it marks NeedsReconcile, default 5 min,
	// the default not-ready toleration. The mark holds nothing and kills
	// nothing.
	UnreconciledAfter time.Duration

	// K3sFile and HookFile are the k3s and scav-hook this build carries,
	// nil in a build without the release tag. A joined machine extracts
	// them into BinDir, default bin next to StatePath, at every start.
	// BaseSpec is the base spec join wrote, default join.BaseSpecPath. k3s
	// never starts while the hook it runs is missing; the machine is held
	// meanwhile.
	K3sFile, HookFile *bundle.File
	BinDir, BaseSpec  string

	// RuntimeInfo reads containerd's CRI Status verbose info for the
	// runtime check. Unset, it comes from the Runtime when that offers
	// Info, as the CRI client does. A fake Runtime without it, as in unit
	// tests, runs no runtime check.
	RuntimeInfo func(context.Context) (map[string]string, error)

	// Cooldown is the quiet time after the owner leaves, default
	// machine.Cooldown.
	Cooldown time.Duration

	// Updates. Version is the running scav's, default version.String().
	// ReleasePub checks a release's signature; nil refuses every update.
	// Exe is the scav an update replaces, default join.ScavPath.
	// UpdateRetry is the wait after a failed update, default 10 min.
	// InstallCarried has the new scav extract its k3s and hook and returns
	// the hook's path, default running it as scav install-carried.
	Version        string
	ReleasePub     *mldsa.PublicKey
	Exe            string
	UpdateRetry    time.Duration
	InstallCarried func(ctx context.Context, exe, binDir string) (string, error)
}

func (c Config) withDefaults() Config {
	def := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&c.OwnerInterval, 2*time.Second)
	def(&c.SettleInterval, 200*time.Millisecond)
	def(&c.ReapInterval, time.Second)
	def(&c.TickInterval, time.Second)
	def(&c.DriverInterval, 30*time.Second)
	def(&c.SettleTimeout, 10*time.Second)
	def(&c.VerifyTimeout, 15*time.Second)
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = "/sys/fs/cgroup"
	}
	if c.Exempt == nil {
		c.Exempt = exempt.Default()
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	def(&c.DNATInterval, 30*time.Second)
	def(&c.ReportInterval, 5*time.Second)
	def(&c.UnreconciledAfter, 5*time.Minute)
	def(&c.Cooldown, machine.Cooldown)
	def(&c.UpdateRetry, 10*time.Minute)
	if c.Version == "" {
		c.Version = version.String()
	}
	if c.InstallCarried == nil {
		c.InstallCarried = installCarried
	}
	dir := filepath.Dir(c.StatePath)
	str := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	str(&c.JoinPath, filepath.Join(dir, "join.json"))
	str(&c.TailnetDir, filepath.Join(dir, "tailnet"))
	str(&c.IdentityPath, filepath.Join(dir, "identity"))
	str(&c.K3sConfig, filepath.Join(dir, "k3s-agent.yaml"))
	if c.K3sFile == nil {
		str(&c.K3s, join.DefaultK3s)
	}
	str(&c.BinDir, filepath.Join(dir, "bin"))
	str(&c.BaseSpec, join.BaseSpecPath)
	str(&c.Exe, join.ScavPath)
	str(&c.ForwardAddr, dnat.ForwardAddr)
	str(&c.ResolvConf, podns.ResolvConfPath)
	if c.PodNSPort == 0 {
		c.PodNSPort = podns.Port
	}
	if c.PodFW == nil {
		c.PodFW = podfw.Exec{}
	}
	if c.Iptables == nil {
		c.Iptables = dnat.Exec{}
	}
	return c
}

type daemon struct {
	cfg  Config
	ctx  context.Context
	g    *gate.Gate
	m    *machine.Machine
	rt   runtime.Runtime
	deps reclaim.Deps
	// retrying is set while reconciles fail before killing anything. Only
	// the answers goroutine uses it.
	retrying bool

	// reclaimMu serialises reclaims. reclaiming is true while one runs. An
	// update keeps it until the process exits.
	reclaimMu  ctxMutex
	reclaiming atomic.Bool
	// verifiedSince is the Since of the Owner hold under which the last
	// reclaim verified. While that same hold stands the gate has stayed
	// shut, so the owner loop need not reclaim again. Zero means none.
	verifiedMu    sync.Mutex
	verifiedSince time.Time

	// listFailing is true while refreshing the tenant list fails, so the
	// error is logged once per transition.
	listFailing atomic.Bool
	// runtimeDown is true while the runtime check gets no answer from
	// containerd, so that is logged once per transition.
	runtimeDown atomic.Bool
	// refreshMu serialises tenant list refreshes.
	refreshMu sync.Mutex

	// reporter is set once a joined machine starts reporting. Until then a
	// reclaim reports nothing.
	reporter atomic.Pointer[report.Reporter]
	// refused holds the UIDs of pods whose refused start went to the
	// reporter, and when, so each pod is reported once.
	refusedMu sync.Mutex
	refused   map[string]time.Time
	// start is when Run began, the reference for unreconciled-work until
	// the server first answers.
	start time.Time

	// offers holds the server's latest update offer for the updater.
	offers chan joinproto.AgentUpdate
}

// Run runs the agent until ctx is done, or a socket server fails.
func Run(ctx context.Context, c Config) error {
	c = c.withDefaults()
	// (1) cgroup v2, which the cgroup.kill fallback relies on.
	if _, err := os.Stat(filepath.Join(c.CgroupRoot, "cgroup.controllers")); err != nil {
		return fmt.Errorf("scav needs cgroup v2: %w", err)
	}
	if c.GPU == nil {
		return errors.New("no gpu backend")
	}
	// One agent per state dir, held for the life of the process, before
	// any socket or the state is touched.
	unlock, err := lockStateDir(c.StatePath)
	if err != nil {
		return err
	}
	defer unlock()
	rt, cached := c.Runtime, c.Cached
	if rt == nil {
		cri, err := runtime.NewCRI(c.CRISocket, c.ProcRoot, c.Exempt)
		if err != nil {
			return err
		}
		defer cri.Close()
		rt, cached = cri, cri.Cached
	}

	// (2) The machine. The gate stays shut until Start.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g := gate.New()
	d := &daemon{cfg: c, ctx: ctx, g: g, rt: rt, start: c.Clock(), offers: make(chan joinproto.AgentUpdate, 1),
		reclaimMu: newCtxMutex()}
	m, err := machine.New(c.StatePath, g, c.Clock,
		machine.WithCooldown(c.Cooldown), machine.WithOrphans(d.killOrphans),
		machine.WithPhaseChange(d.phaseChanged))
	if err != nil {
		return err
	}
	d.m = m
	d.deps = reclaim.Deps{
		Gate:        g,
		Runtime:     rt,
		Cached:      cached,
		Kill:        func(path string) error { return runtime.KillCgroup(c.CgroupRoot, path) },
		GPU:         c.GPU,
		ContainerOf: d.containerOf,
		CgroupOf:    func(pid int) (string, error) { return proc.CgroupPath(c.ProcRoot, pid) },
		OnTenants:   d.onTenants,
		Settle:      c.SettleTimeout,
		Verify:      c.VerifyTimeout,
	}
	st := m.Snapshot()
	log.Printf("state loaded: %s, holds %v", m.Phase(false), holdNames(st))

	// A joined machine silent for too long before this start may have had
	// its pods replaced: mark it to reconcile. That kills nothing.
	jst, isJoined := loadJoin(c.JoinPath)
	if isJoined {
		d.checkSilence()
	}

	// (3) Not lending: tenants left from before must be gone before any
	// socket accepts.
	if p := m.Phase(false); p != state.Lending {
		log.Printf("startup: machine is %s, killing leftover tenants", p)
		d.reclaimLocking()
	}

	// (4) and (5) The sockets, hook first.
	hookL, err := listen(c.HookSocket, 0o600, "")
	if err != nil {
		return fmt.Errorf("hook socket: %w", err)
	}
	defer hookL.Close()
	ownerL, err := listen(c.OwnerSocket, 0o660, OwnerGroup)
	if err != nil {
		return fmt.Errorf("owner socket: %w", err)
	}
	defer ownerL.Close()

	var wg sync.WaitGroup
	errc := make(chan error, 2)
	wg.Go(func() { errc <- api.ServeHook(hookL, d.admit) })
	wg.Go(func() { errc <- api.ServeOwner(ownerL, d) })

	// (6) Loops. The first driver check and owner poll run here, so a bad
	// driver or an unreadable GPU holds the machine before the gate opens.
	if c.DriverCheck != nil {
		d.checkDriver()
		wg.Go(func() { d.every(c.DriverInterval, d.checkDriver) })
	}
	d.firstPoll()
	wg.Go(func() { owner.Loop(ctx, c.OwnerInterval, d.poll, m, d.ownerReclaim) })
	wg.Go(func() { d.every(c.SettleInterval, d.settle) })
	wg.Go(func() { d.every(c.ReapInterval, d.reap) })
	wg.Go(func() { d.every(c.TickInterval, d.tick) })
	if c.NRISocket != "" {
		p := nriplugin.NewPlugin(g, c.Exempt)
		p.OnRefused = d.refusedStart
		wg.Go(func() { p.Run(ctx, c.NRISocket) })
	}

	// (7) A joined machine: the pod firewall, the tailnet node and the
	// forwarder, the DNAT rule, then the k3s agent. The gate waits for the
	// first pod firewall install and DNAT check, up to about 50 s if
	// iptables hangs, which only keeps it shut longer. A failed pod firewall
	// install saves the podfw hold before the gate can open, and retries.
	// The pod DNS forwarder is the same: its resolv.conf is written and its
	// sockets bound before k3s starts, or the podns hold is saved.
	// Nothing else here holds it up, and k3s may start before the gate
	// opens: the hook refuses tenants until then. The reporter starts with
	// them; a reclaim before this point reports nothing. Run stops it all
	// before it returns.
	updated := make(chan struct{})
	if isJoined {
		wg.Go(d.startPodFW(jst))
		wg.Go(d.startPodNS(jst))
		if info := runtimeInfo(c, rt); info != nil {
			wg.Go(d.startRuntimeCheck(info))
		}
		j := startJoined(ctx, c, jst, d.snapshot, d.checkCarried, d.afterK3s)
		var answers <-chan joinproto.ReportAnswer
		if j.rep != nil {
			d.reporter.Store(j.rep)
			answers = j.rep.Answers()
			wg.Go(func() { d.updater(j.fetch, updated) })
		}
		wg.Go(func() { j.run(ctx) })
		wg.Go(func() { d.answers(answers) })
	}

	// (8) Last: open the gate if the machine is lending.
	m.Start()
	log.Printf("agent started: %s", m.Phase(false))

	var runErr error
	select {
	case <-ctx.Done():
	case <-updated:
		runErr = ErrUpdated
	case runErr = <-errc:
		if runErr == nil {
			runErr = errors.New("socket server stopped")
		}
		log.Printf("socket server failed: %v", runErr)
	}
	cancel()
	hookL.Close()
	ownerL.Close()
	wg.Wait()
	return runErr
}

// errStopping is a reclaim that could not start because the agent stops.
var errStopping = errors.New("the agent is stopping, its next start reclaims")

// ctxMutex is a mutex whose Lock gives up when a context ends.
type ctxMutex struct{ ch chan struct{} }

func newCtxMutex() ctxMutex { return ctxMutex{ch: make(chan struct{}, 1)} }

// Lock takes the mutex, or returns false once ctx ends.
func (m *ctxMutex) Lock(ctx context.Context) bool {
	select {
	case m.ch <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// TryLock takes the mutex if it is free.
func (m *ctxMutex) TryLock() bool {
	select {
	case m.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *ctxMutex) Unlock() { <-m.ch }

// lockStateDir takes an exclusive lock on scav.lock next to the state file.
// A lock held by another process means another agent, or a scav join or
// leave, is running, and returns join.ErrLocked.
func lockStateDir(statePath string) (func(), error) {
	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l, err := statelock.Acquire(dir)
	if errors.Is(err, statelock.ErrHeld) {
		return nil, join.ErrLocked
	}
	if err != nil {
		return nil, err
	}
	return l.Release, nil
}

// listenMu serialises the umask change around net.Listen.
var listenMu sync.Mutex

// listen opens a unix socket at path with mode, replacing a stale socket
// file. With group set it hands the socket to that group, or warns. The
// socket is created under umask 077, so it is never open to others before
// the chmod.
func listen(path string, mode os.FileMode, group string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	switch fi, err := os.Lstat(path); {
	case err == nil && fi.Mode()&fs.ModeSocket == 0:
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	case err == nil:
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	listenMu.Lock()
	old := syscall.Umask(0o077)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	listenMu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	if group != "" {
		chgrp(path, group)
	}
	return l, nil
}

func chgrp(path, group string) {
	grp, err := user.LookupGroup(group)
	if err != nil {
		log.Printf("warning: group %s not found, %s is root only", group, path)
		return
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err == nil {
		err = os.Chown(path, -1, gid)
	}
	if err != nil {
		log.Printf("warning: cannot give %s to group %s: %v", path, group, err)
	}
}

// every runs f every interval until the daemon stops.
func (d *daemon) every(interval time.Duration, f func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

func (d *daemon) containerOf(pid int) (string, bool, error) {
	return proc.ContainerOf(d.cfg.ProcRoot, pid)
}

func (d *daemon) poll() ([]state.HostJob, error) {
	return owner.Poll(d.cfg.GPU, d.containerOf, func(pid int) (uint64, error) {
		return proc.StartTime(d.cfg.ProcRoot, pid)
	})
}

// firstPoll does one owner poll before the gate opens, so an unreadable
// GPU holds the machine before it can lend. A gpu-unreadable hold, set
// here or carried from before a restart, clears on the first good poll,
// here or in owner.Loop.
func (d *daemon) firstPoll() {
	jobs, err := d.poll()
	if err != nil {
		log.Printf("owner: gpu unreadable: %v", err)
		if err := d.m.SetHold(state.GPUUnreadable, err.Error()); err != nil {
			log.Printf("owner: hold gpu-unreadable: %v", err)
		}
		return
	}
	if d.held(state.GPUUnreadable) {
		if err := d.m.ClearHold(state.GPUUnreadable); err != nil {
			log.Printf("owner: clear gpu-unreadable: %v", err)
		} else {
			log.Printf("owner: gpu readable again")
		}
	}
	if len(jobs) > 0 {
		log.Printf("owner: %d host jobs on the gpu", len(jobs))
		if err := d.m.SetHostJobs(jobs); err != nil {
			log.Printf("owner: set host jobs: %v", err)
		}
		d.ownerReclaim()
	}
}

func (d *daemon) held(r state.Reason) bool {
	_, ok := d.m.Snapshot().Holds[r]
	return ok
}

// admit is the hook socket's decision.
func (d *daemon) admit(a gate.Admission) error {
	if err := d.g.Admit(a); err != nil {
		p := d.m.Phase(d.reclaiming.Load())
		log.Printf("hook: refused %s %s/%s, machine is %s", short(a.ID), a.Namespace, a.Pod, p)
		d.refusedStart(a.Namespace, a.Pod, a.PodUID)
		return fmt.Errorf("machine is %s", p)
	}
	log.Printf("hook: admitted %s %s/%s", short(a.ID), a.Namespace, a.Pod)
	return nil
}

// reclaimLocking runs one reclaim, waiting for any running one first.
// When the daemon stops first, as it does after an update, the reclaim does
// not run and the result says so; the hold that asked for it is saved, and
// the next start reclaims under it.
func (d *daemon) reclaimLocking() reclaim.Result {
	if !d.reclaimMu.Lock(d.ctx) {
		return reclaim.Result{Err: errStopping}
	}
	defer d.reclaimMu.Unlock()
	return d.reclaimLocked()
}

// ownerReclaim is the owner loop's reclaim. It skips when a reclaim is
// running, or when the machine is still under the Owner hold a reclaim
// already verified.
func (d *daemon) ownerReclaim() {
	if !d.reclaimMu.TryLock() {
		log.Printf("owner: reclaim already running")
		return
	}
	defer d.reclaimMu.Unlock()
	if d.m.Phase(false) == state.OwnerHeld && d.stillVerified() {
		return
	}
	log.Printf("owner: job on the gpu outside scav, reclaiming")
	d.reclaimLocked()
}

// reclaimLocked runs a reclaim with reclaimMu held. The caller has set a
// hold. A failed verification quarantines the machine with verify-failed,
// and a verified one clears that hold. A reclaim cut short by shutdown
// sets nothing.
func (d *daemon) reclaimLocked() reclaim.Result {
	d.reclaiming.Store(true)
	defer d.reclaiming.Store(false)
	res := reclaim.Run(d.ctx, d.deps)
	if afterReclaim != nil {
		defer afterReclaim(res)
	}
	if len(res.Killed) > 0 {
		log.Printf("reclaim: killed %v", shortAll(res.Killed))
	}
	if len(res.CgroupKilled) > 0 {
		log.Printf("reclaim: killed by cgroup.kill, the runtime did not stop them: %v", shortAll(res.CgroupKilled))
	}
	if res.Err != nil {
		d.setVerified(time.Time{})
		if d.ctx.Err() != nil {
			// Shutdown cut it short. The hold that started it keeps the
			// gate shut, and the next startup reclaims and verifies.
			log.Printf("reclaim: stopped by shutdown after %s", fmtDur(res.Phases["total"]))
			return res
		}
		log.Printf("reclaim: failed after %s: %v", fmtDur(res.Phases["total"]), res.Err)
		if err := d.m.SetHold(state.VerifyFailed, res.Err.Error()); err != nil {
			log.Printf("reclaim: hold verify-failed: %v", err)
		}
		return res
	}
	if d.held(state.VerifyFailed) {
		if err := d.m.ClearHold(state.VerifyFailed); err != nil {
			log.Printf("reclaim: clear verify-failed: %v", err)
		} else {
			log.Printf("reclaim: verified, verify-failed cleared")
		}
	}
	d.setVerified(d.m.Snapshot().Holds[state.Owner].Since)
	log.Printf("reclaim: verified in %s (settle %s, kill %s, verify %s)",
		fmtDur(res.Phases["total"]), fmtDur(res.Phases["settle"]), fmtDur(res.Phases["kill"]), fmtDur(res.Phases["verify"]))
	return res
}

func (d *daemon) setVerified(since time.Time) {
	d.verifiedMu.Lock()
	defer d.verifiedMu.Unlock()
	d.verifiedSince = since
}

// stillVerified reports whether the Owner hold standing now is the one the
// last reclaim verified under.
func (d *daemon) stillVerified() bool {
	d.verifiedMu.Lock()
	since := d.verifiedSince
	d.verifiedMu.Unlock()
	h, ok := d.m.Snapshot().Holds[state.Owner]
	return ok && !since.IsZero() && h.Since.Equal(since)
}

// settle marks in-flight admissions settled once the runtime sees them
// running or gone. A start seen running refreshes the tenant cache first,
// so by the time it is settled reclaim's fallback knows its cgroup. A
// reclaim settles on its own.
func (d *daemon) settle() {
	if d.reclaiming.Load() {
		return
	}
	var done []string
	started := false
	for _, a := range d.g.Inflight() {
		ctx, cancel := context.WithTimeout(d.ctx, callTimeout)
		running, gone, err := d.rt.State(ctx, a.ID)
		cancel()
		if err == nil && (running || gone) {
			done = append(done, a.ID)
			started = started || running
		}
	}
	if started {
		d.refreshTenants()
	}
	for _, id := range done {
		d.g.Settled(id)
	}
}

// refreshTenants lists the tenants, which refreshes the runtime's cache.
// Calls are serialised, so the last list cached is the latest one. A
// failure is logged when it starts and when it ends, not on every call.
func (d *daemon) refreshTenants() ([]runtime.Container, error) {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	ctx, cancel := context.WithTimeout(d.ctx, callTimeout)
	tenants, err := d.rt.Tenants(ctx)
	cancel()
	switch {
	case err != nil && !d.listFailing.Swap(true):
		log.Printf("runtime: cannot list tenants, reclaim falls back on the last list: %v", err)
	case err == nil && d.listFailing.Swap(false):
		log.Printf("runtime: listing tenants again")
	}
	return tenants, err
}

// reap refreshes the tenant cache on every tick while no reclaim runs, and
// stops running tenants while the gate is shut. Stopping is cleanup, not
// the barrier: an admission still in flight is left to settle.
func (d *daemon) reap() {
	if d.reclaiming.Load() {
		return
	}
	tenants, err := d.refreshTenants()
	if err != nil || d.g.IsOpen() {
		return
	}
	inflight := map[string]bool{}
	for _, a := range d.g.Inflight() {
		inflight[a.ID] = true
	}
	for _, t := range tenants {
		if !t.Running || inflight[t.ID] {
			continue
		}
		log.Printf("reaper: stopping %s %s/%s while the gate is shut", short(t.ID), t.Namespace, t.Pod)
		ctx, cancel := context.WithTimeout(d.ctx, callTimeout)
		err := d.rt.Stop(ctx, t.ID)
		cancel()
		if err == nil {
			continue
		}
		log.Printf("reaper: stop %s: %v", short(t.ID), err)
		if t.CgroupPath != "" {
			if err := runtime.KillCgroup(d.cfg.CgroupRoot, t.CgroupPath); err != nil {
				log.Printf("reaper: kill cgroup of %s: %v", short(t.ID), err)
			}
		}
	}
}

func (d *daemon) tick() {
	d.m.Tick()
	if d.m.Phase(false) == state.Lending {
		d.setVerified(time.Time{})
	}
}

// checkDriver holds the machine while the kernel and userspace drivers
// differ. An error leaves the hold as it is.
func (d *daemon) checkDriver() {
	mismatch, err := d.cfg.DriverCheck()
	if err != nil {
		log.Printf("driver check: %v", err)
		return
	}
	held := d.held(state.DriverMismatch)
	switch {
	case mismatch && !held:
		log.Printf("driver check: kernel and userspace drivers differ")
		if err := d.m.SetHold(state.DriverMismatch, "kernel and userspace drivers differ"); err != nil {
			log.Printf("driver check: hold driver-mismatch: %v", err)
		}
	case !mismatch && held:
		log.Printf("driver check: drivers match again")
		if err := d.m.ClearHold(state.DriverMismatch); err != nil {
			log.Printf("driver check: clear driver-mismatch: %v", err)
		}
	}
}

// Status implements api.OwnerHandler.
func (d *daemon) Status() api.Reply {
	return api.Reply{
		OK:       true,
		Phase:    string(d.m.Phase(d.reclaiming.Load())),
		Holds:    holdNames(d.m.Snapshot()),
		Inflight: len(d.g.Inflight()),
	}
}

// Pause implements api.OwnerHandler.
func (d *daemon) Pause() api.Reply {
	log.Printf("owner: pause")
	return replyErr(d.m.SetHold(state.Pause, "paused by owner"))
}

// Resume implements api.OwnerHandler.
func (d *daemon) Resume() api.Reply {
	log.Printf("owner: resume")
	return replyErr(d.m.ClearHold(state.Pause))
}

// Reclaim implements api.OwnerHandler. The Owner hold it sets stays until
// release. If saving the hold fails the gate is shut anyway, so the
// reclaim still runs and the owner gets the card, but the reply says the
// hold was not saved.
func (d *daemon) Reclaim(context.Context) api.Reply {
	log.Printf("owner: reclaim")
	holdErr := d.m.HoldOwner("reclaim")
	if holdErr != nil {
		log.Printf("owner: hold: %v", holdErr)
	}
	res := d.reclaimLocking()
	rep := resultReply(res)
	if rep.OK && holdErr != nil {
		rep.OK, rep.Error = false, "owner hold not saved: "+holdErr.Error()
	}
	return rep
}

// BeginExec implements api.OwnerHandler.
func (d *daemon) BeginExec(context.Context) (string, api.Reply) {
	id, err := d.m.BeginSession()
	if err != nil {
		log.Printf("owner: exec session: %v", err)
		return "", api.Reply{Error: err.Error()}
	}
	log.Printf("owner: exec session %s", id)
	return id, resultReply(d.reclaimLocking())
}

// EndExec implements api.OwnerHandler.
func (d *daemon) EndExec(session string) {
	log.Printf("owner: exec session %s ended", session)
	if err := d.m.EndSession(session); err != nil {
		log.Printf("owner: end session %s: %v", session, err)
	}
}

// Release implements api.OwnerHandler.
func (d *daemon) Release() api.Reply {
	log.Printf("owner: release")
	err := d.m.Release()
	if err != nil {
		return replyErr(err)
	}
	d.setVerified(time.Time{})
	return api.Reply{OK: true, Cooldown: d.cfg.Cooldown.String()}
}

func replyErr(err error) api.Reply {
	if err != nil {
		return api.Reply{Error: err.Error()}
	}
	return api.Reply{OK: true}
}

func resultReply(res reclaim.Result) api.Reply {
	phases := make(map[string]string, len(res.Phases))
	for k, v := range res.Phases {
		phases[k] = fmtDur(v)
	}
	if res.Err != nil {
		return api.Reply{Error: res.Err.Error(), Phases: phases}
	}
	return api.Reply{OK: true, Phases: phases}
}

// fmtDur rounds to the millisecond, or the microsecond below that.
func fmtDur(v time.Duration) string {
	if v >= time.Millisecond {
		return v.Round(time.Millisecond).String()
	}
	return v.Round(time.Microsecond).String()
}

func holdNames(st state.State) []string {
	out := make([]string, 0, len(st.Holds))
	for r := range st.Holds {
		out = append(out, string(r))
	}
	slices.Sort(out)
	return out
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func shortAll(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = short(id)
	}
	return out
}
