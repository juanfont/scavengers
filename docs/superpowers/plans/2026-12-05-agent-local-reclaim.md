# Agent: local reclaim on one machine. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `scav` binary whose agent gives a machine back to its owner within seconds, with no API server or kubelet involved, and refuses borrowed containers while the owner holds it.

**Architecture:** The agent keeps a set of holds on disk. The gate is open only while that set is empty. An OCI `createRuntime` hook asks the agent before any tenant container starts, and an NRI plugin checks again before the task starts. Reclaim is gate, settle, kill, verify, built from small interfaces (gate, runtime, GPU, process lookup) so the order and the timeouts are unit-tested with fakes. An integration harness runs the real binary in k3s in Docker with a fake GPU.

**Tech Stack:** Go 1.27.4, k3s v1.37.3+k3s1 (containerd 2.3.7-k3s1), CRI API `k8s.io/cri-api`, NRI `github.com/containerd/nri` v0.12.x, NVML through `github.com/NVIDIA/go-nvml`.

**Spec:** The design doc, https://claude.ai/artifact/S7ExymKz3PSYz2tto1rE8q (sections Reclaim, When things fail, Machines and the agent), plus `spike/gate/FINDINGS.md`. Read both. `spike/gate/` holds working code for the hook, the agent socket and the k3s node setup; reuse what fits.

**Not in this plan:** join, leave, enrolment, tsnet, reporting to the controller, Kueue, the server. Those are later plans. The agent here runs standalone on a node set up by the test harness.

## Global Constraints

- Module `github.com/juanfont/scavengers`, `go 1.27.4` in go.mod. Licence EUPL v1.2.
- One binary, `scav`. `scav agent` runs the daemon as root. `scav hook` is the OCI hook. Owner commands are `scav status|pause|resume|reclaim --wait|exec -- CMD|release`.
- The agent holds no Kubernetes credential and talks only to the CRI socket, `/run/k3s/containerd/containerd.sock` by default.
- State file `/var/lib/scav/state.json`, written to a temp file, fsynced, renamed, directory fsynced, before the change takes effect.
- Hook socket `/run/scav/hook.sock`, mode 0600, root only. Owner socket `/run/scav/agent.sock`, mode 0660, group `scav`.
- Exempt namespaces by default: `kube-system`, `kube-public`, `kube-node-lease`, `scav-system`. Sandboxes and non-CRI containers are exempt. Everything else is a tenant.
- Timeouts: settle 10 s, verify 15 s. Cooldown is 10 quiet minutes. Kill has no grace.
- A missing state file means the gate stays shut until state is read. An unreadable one means quarantine with reason `unknown-state`. The gate never opens on doubt.
- NVML that can't be read makes the machine unavailable with hold `gpu-unreadable`. It never reads as idle.
- User-facing text follows the user's style: short, plain, no em or en dashes.

## Review Focus

1. **The agent restarts while an owner `scav exec` session is open.** The owner expects to keep the machine. Sessions don't survive a restart, so a persisted owner hold stays until `scav release`. Test in Task 3.
2. **Two `scav exec` sessions, the first ends.** The machine stays held until the last one ends. Test in Task 3 and Task 9.
3. **containerd is unreachable when the owner reclaims.** The owner still gets the card. Kill falls back to `cgroup.kill` on the cached cgroup paths. Test in Task 7.
4. **The owner already has memory on the card when they reclaim.** Verification passes, since only Scav processes count. Test in Task 7.
5. **The agent restarts in the middle of a cooldown.** Cooldown continues from its persisted deadline instead of starting over or skipping to Lending. Test in Task 3.

---

## File structure

```
cmd/scav/main.go                     subcommand dispatch
internal/agent/state/                holds, persisted state, derived machine state
internal/agent/gate/                 the barrier (exists; loses its own persistence)
internal/agent/machine/              holds -> gate, sessions, cooldown, transitions
internal/agent/gpu/gpu.go            GPU interface
internal/agent/gpu/fake/             scripted fake backend, and "mirror" mode
internal/agent/gpu/nvml/             NVML backend
internal/agent/proc/                 pid -> container ID from /proc/<pid>/cgroup
internal/agent/runtime/              CRI client, tenant filter, cgroup.kill fallback
internal/agent/reclaim/              gate, settle, kill, verify
internal/agent/owner/                host-job detection loop
internal/agent/api/                  socket protocol, hook and owner servers
internal/agent/hook/                 the OCI hook's decision
internal/agent/nriplugin/            NRI second check
internal/agent/daemon/               wiring and startup order
internal/cli/                        owner commands
deploy/k3s/                          containerd drop-in, base spec generator
test/integration/                    k3s-in-Docker harness and acceptance tests
```

---

### Task 1: Persisted state and holds

**Files:**
- Create: `internal/agent/state/state.go`, `internal/agent/state/state_test.go`

**Interfaces:**
- Produces:
  - `type Reason string` with constants `Owner`, `Pause`, `Admin`, `DriverMismatch`, `UnhealthyGPU`, `UnknownVersion`, `UnreconciledWork`, `VerifyFailed`, `GPUUnreadable`, `UnknownState`.
  - `type State struct { Holds map[Reason]Hold; CooldownUntil time.Time; HostJobs []HostJob }`
  - `type Hold struct { Since time.Time; Note string }`, `type HostJob struct { PID int; StartTime uint64 }`
  - `type Phase string` with `Lending`, `Reclaiming`, `OwnerHeld`, `Cooldown`, `Quarantined`.
  - `func (s State) Phase(now time.Time, reclaiming bool) Phase`
  - `func Load(path string) (State, error)` and `func Save(path string, s State) error`

- [ ] **Step 1: Write the failing tests**

```go
func TestPhase(t *testing.T) {
    now := time.Unix(1000, 0)
    cases := []struct{ s State; reclaiming bool; want Phase }{
        {State{}, false, Lending},
        {State{}, true, Reclaiming},
        {State{Holds: map[Reason]Hold{Owner: {}}}, false, OwnerHeld},
        {State{CooldownUntil: now.Add(time.Minute)}, false, Cooldown},
        {State{CooldownUntil: now.Add(-time.Second)}, false, Lending},
        {State{Holds: map[Reason]Hold{Owner: {}, Admin: {}}}, false, Quarantined},
        {State{Holds: map[Reason]Hold{VerifyFailed: {}}}, false, Quarantined},
    }
    // assert Phase(now, reclaiming) == want for each
}
func TestLoadMissingIsError(t *testing.T)        // os.ErrNotExist is returned, callers keep the gate shut
func TestLoadCorruptIsError(t *testing.T)        // not ErrNotExist
func TestSaveLoadRoundTrip(t *testing.T)         // holds, CooldownUntil and HostJobs survive
func TestSaveFailureLeavesOldFile(t *testing.T)  // unwritable dir: error, previous file intact
```

- [ ] **Step 2: Run** `go test ./internal/agent/state/` and expect compile failures.
- [ ] **Step 3: Implement.** Move `write()` from `internal/agent/gate/gate.go` here as the body of `Save`. A hold other than `Owner` makes the phase `Quarantined`, even next to an owner hold.
- [ ] **Step 4: Run** `go test -race ./internal/agent/state/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: persisted holds and derived machine phase"`

### Task 2: Gate without persistence

**Files:**
- Modify: `internal/agent/gate/gate.go`, `internal/agent/gate/gate_test.go`

**Interfaces:**
- Produces: `func New() *Gate` (starts shut), `Admit(Admission) error`, `Check() error`, `Settled(id string)`, `Inflight() []Admission`, `Shut() []Admission`, `Open()`, `IsOpen() bool`. `ErrShut` stays. `Load`, the state file and `Reason()` go away.

- [ ] **Step 1: Update the tests.** Keep `TestShutReturnsInflight` and `TestNoAdmissionEscapesShut`. Replace the file tests with `TestNewIsShut`. Drop the persistence tests, which now live in Task 1.
- [ ] **Step 2: Run** `go test ./internal/agent/gate/` and expect compile failures.
- [ ] **Step 3: Implement** by removing persistence. `Open` and `Shut` no longer return errors.
- [ ] **Step 4: Run** `go test -race ./internal/agent/gate/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: gate is an in-memory barrier, state moves to holds"`

### Task 3: Machine: holds drive the gate

**Files:**
- Create: `internal/agent/machine/machine.go`, `internal/agent/machine/machine_test.go`

**Interfaces:**
- Consumes: `state.Load/Save/State/Reason`, `gate.Gate`.
- Produces:
  - `func New(path string, g *gate.Gate, clock func() time.Time) (*Machine, error)` loads state. Missing file: empty state saved, gate stays shut until `Start`. Corrupt: `UnknownState` hold.
  - `func (m *Machine) Start()` opens the gate if the phase is `Lending`.
  - `SetHold(r state.Reason, note string) error` and `ClearHold(r state.Reason) error` persist first, then shut or open the gate.
  - `BeginSession() (id string, err error)` and `EndSession(id string) error`. Sessions are in memory. The first sets the `Owner` hold. The last one ending clears it and sets `CooldownUntil = now + 10m`.
  - `Release() error` clears `Owner`, drops all sessions and host jobs, and starts cooldown.
  - `SetHostJobs([]state.HostJob) error`. A non-empty list sets `Owner` with note `host job`. Going empty with no sessions starts cooldown.
  - `Tick()` opens the gate once cooldown has passed and no other hold is set.
  - `Phase(reclaiming bool) state.Phase` and `Snapshot() state.State`.

- [ ] **Step 1: Write the failing tests**

```go
func TestStartsShutUntilStart(t *testing.T)            // gate shut after New, open after Start on empty state
func TestCorruptStateQuarantines(t *testing.T)         // Holds has UnknownState, gate stays shut after Start
func TestHoldPersistsBeforeGateShuts(t *testing.T)     // after SetHold, Load(path) shows the hold
func TestLastSessionEndsIntoCooldown(t *testing.T) {
    // BeginSession a, BeginSession b, EndSession a: Phase == OwnerHeld
    // EndSession b: Phase == Cooldown, CooldownUntil == now+10m, gate shut
    // clock += 10m; Tick(): Phase == Lending, gate open
}
func TestRestartKeepsOwnerHold(t *testing.T)           // BeginSession, new Machine on same path: OwnerHeld, gate shut after Start
func TestRestartMidCooldownKeepsDeadline(t *testing.T) // cooldown at now+10m, clock +4m, new Machine: CooldownUntil unchanged, Phase Cooldown
func TestOtherHoldBlocksCooldownExit(t *testing.T)     // cooldown passes with Admin set: Quarantined, gate shut
func TestClearingOneHoldKeepsOthers(t *testing.T)      // Admin and Pause set, ClearHold(Admin): gate still shut
```

- [ ] **Step 2: Run** `go test ./internal/agent/machine/` and expect compile failures.
- [ ] **Step 3: Implement.** One mutex guards state and sessions. Every mutation follows the order: build the next state, `state.Save`, apply to the gate. If `Save` fails on a change that shuts, shut the gate anyway and return the error. On a change that opens, keep the gate shut.
- [ ] **Step 4: Run** `go test -race ./internal/agent/machine/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: machine state drives the gate, sessions and cooldown"`

### Task 4: GPU interface and fake backend

**Files:**
- Create: `internal/agent/gpu/gpu.go`, `internal/agent/gpu/fake/fake.go`, `internal/agent/gpu/fake/fake_test.go`

**Interfaces:**
- Produces:
  - `type Device struct { UUID string; Index int; DisplayActive bool }`
  - `type Process struct { PID int; StartTime uint64; UsedBytes uint64; Compute bool }`
  - `type GPU interface { Devices() ([]Device, error); Processes(uuid string) ([]Process, error) }`
  - `fake.New(devices ...gpu.Device) *Fake` with `Add(uuid string, p gpu.Process)`, `Remove(pid int)`, `FailNext(err error)`.
  - `fake.Mirror(uuid string, pids func() []int) gpu.GPU` reports every PID that `pids` returns as a compute process using 1 GiB. The integration harness uses it to make every tenant container look like it holds the card.

- [ ] **Step 1: Write the failing tests:** `TestFakeAddRemove`, `TestFakeFailNext` (one call errors, the next succeeds), `TestMirror` (PIDs 10 and 11 give two compute processes).
- [ ] **Step 2: Run** `go test ./internal/agent/gpu/...` and expect compile failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test -race ./internal/agent/gpu/...` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: GPU interface with a fake backend"`

### Task 5: Process to container lookup

**Files:**
- Create: `internal/agent/proc/proc.go`, `internal/agent/proc/proc_test.go`, `internal/agent/proc/testdata/`

**Interfaces:**
- Produces: `func ContainerOf(procRoot string, pid int) (id string, ok bool, err error)` and `func StartTime(procRoot string, pid int) (uint64, error)` (field 22 of `/proc/<pid>/stat`).

- [ ] **Step 1: Write the failing test.** Table test over fixtures in `testdata/<pid>/cgroup` and `testdata/<pid>/stat`:
  - systemd driver: `0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<64 hex>.scope` gives the 64 hex ID.
  - cgroupfs driver, which k3s uses by default: `0::/kubepods/burstable/pod<uid>/<64 hex>` gives the ID.
  - a login session `0::/user.slice/user-1000.slice/session-3.scope` gives `ok == false`.
  - a missing pid gives an error that satisfies `os.IsNotExist`.
- [ ] **Step 2: Run** `go test ./internal/agent/proc/` and expect compile failures.
- [ ] **Step 3: Implement** by taking the last path element and accepting it when it is 64 hex characters, with any `cri-containerd-` prefix and `.scope` suffix stripped.
- [ ] **Step 4: Run** `go test ./internal/agent/proc/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: map a pid to its container from /proc"`

### Task 6: Runtime: tenant containers, stop and cgroup kill

**Files:**
- Create: `internal/agent/runtime/runtime.go`, `internal/agent/runtime/cgroup.go`, `internal/agent/runtime/runtime_test.go`

**Interfaces:**
- Produces:
  - `type Container struct { ID, Namespace, Pod, Name string; Running bool; CgroupPath string }`
  - `type Runtime interface { Tenants(ctx context.Context) ([]Container, error); Stop(ctx context.Context, id string) error; State(ctx context.Context, id string) (running, gone bool, err error) }`
  - `func NewCRI(socket string, exempt map[string]bool) (*CRI, error)` implements `Runtime`. It keeps the last good `Tenants` result as `Cached() []Container`.
  - `func KillCgroup(cgroupRoot, path string) error` writes `1` to `<cgroupRoot>/<path>/cgroup.kill`.

- [ ] **Step 1: Write the failing tests.** Use a fake `runtimeapi.RuntimeServiceServer` on a Unix socket in `t.TempDir()`:
  - `TestTenantsFiltersExempt`: containers in `kube-system` and `team-a` give only `team-a`.
  - `TestStopUsesZeroTimeout`: the fake records `Timeout == 0`.
  - `TestCachedSurvivesOutage`: one `Tenants` call, stop the fake, `Cached()` still returns the container.
  - `TestKillCgroupWritesOne`: a temp dir with a `cgroup.kill` file contains `1`.
- [ ] **Step 2: Run** `go test ./internal/agent/runtime/` and expect compile failures.
- [ ] **Step 3: Implement.** `CgroupPath` comes from `ContainerStatus` with `Verbose: true`, read from `info.runtimeSpec.linux.cgroupsPath`, and is cached per container ID.
- [ ] **Step 4: Run** `go test -race ./internal/agent/runtime/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: CRI runtime with a cgroup.kill fallback"`

### Task 7: Reclaim: gate, settle, kill, verify

**Files:**
- Create: `internal/agent/reclaim/reclaim.go`, `internal/agent/reclaim/reclaim_test.go`

**Interfaces:**
- Consumes: `gate.Gate`, `runtime.Runtime`, `runtime.KillCgroup`, `gpu.GPU`, `proc.ContainerOf`.
- Produces:
  - `type Deps struct { Gate *gate.Gate; Runtime runtime.Runtime; Cached func() []runtime.Container; Kill func(cgroupPath string) error; GPU gpu.GPU; ContainerOf func(pid int) (string, bool, error); Settle, Verify time.Duration }`
  - `type Result struct { Phases map[string]time.Duration; Killed []string; Err error }`. `Err` is set when verification fails or times out.
  - `func Run(ctx context.Context, d Deps) Result`. It assumes the caller has already set a hold, so the gate is shut.

- [ ] **Step 1: Write the failing tests** with fakes for every dependency:

```go
func TestSettleWaitsForInflight(t *testing.T)        // admitted start becomes running after 300 ms: killed, Phases["settle"] >= 300ms
func TestKillHasNoGrace(t *testing.T)                // Stop called for every tenant, fake asserts timeout 0
func TestRuntimeDownFallsBackToCgroupKill(t *testing.T) // Tenants errors: Kill called for each Cached() CgroupPath, verification still runs
func TestVerifyIgnoresOwnerProcesses(t *testing.T)   // GPU holds owner pid 4242 (no container) and nothing else: Err == nil
func TestVerifyFailsOnScavProcess(t *testing.T)      // a tenant pid stays on the card past Verify: Err != nil
func TestNVMLErrorFailsVerify(t *testing.T)          // GPU errors throughout: Err != nil, never treated as idle
```

- [ ] **Step 2: Run** `go test ./internal/agent/reclaim/` and expect compile failures.
- [ ] **Step 3: Implement.** Settle polls `Runtime.State` every 20 ms for each in-flight admission until it's running or gone, calling `Gate.Settled`, up to `Settle`. Kill stops every running tenant in parallel. Verify loops every 20 ms until no GPU process maps to a tenant container and nothing is in flight, killing again whenever a running tenant reappears.
- [ ] **Step 4: Run** `go test -race ./internal/agent/reclaim/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: reclaim path with verification on the GPU"`

### Task 8: Owner job detection

**Files:**
- Create: `internal/agent/owner/owner.go`, `internal/agent/owner/owner_test.go`

**Interfaces:**
- Consumes: `gpu.GPU`, `proc.ContainerOf`, `proc.StartTime`, `machine.Machine`.
- Produces: `func Poll(g gpu.GPU, containerOf func(int) (string, bool, error), startTime func(int) (uint64, error)) ([]state.HostJob, error)` returns compute processes outside any container. `func Loop(ctx context.Context, interval time.Duration, poll func() ([]state.HostJob, error), m *machine.Machine, reclaim func())`.

- [ ] **Step 1: Write the failing tests:**
  - `TestPollIgnoresContainers`: one container pid and one host pid give one HostJob.
  - `TestPollSkipsGraphics`: a host process with `Compute == false` is ignored.
  - `TestLoopReclaimsOnNewHostJob`: Lending, then a host job appears, so `reclaim` is called once and `SetHostJobs` is set.
  - `TestLoopNVMLErrorHolds`: poll errors set `GPUUnreadable`, and the next good poll clears it.
  - `TestLoopPIDReuse`: the same PID with a different StartTime counts as a new job.
- [ ] **Step 2: Run** `go test ./internal/agent/owner/` and expect compile failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test -race ./internal/agent/owner/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: detect owner jobs started outside Scav"`

### Task 9: Socket API

**Files:**
- Create: `internal/agent/api/api.go`, `internal/agent/api/server.go`, `internal/agent/api/client.go`, `internal/agent/api/api_test.go`

**Interfaces:**
- Produces:
  - Wire format: one JSON object per line. `Request{Op, ID, Namespace, Pod, Container string}`, `Reply{OK bool; Error string; Phase string; Holds []string; Inflight int; Phases map[string]string}`.
  - Hook server ops: `admit`. Owner server ops: `status`, `pause`, `resume`, `reclaim`, `exec`, `release`.
  - `exec` keeps the connection open. The server replies `OK` once the hold is set and reclaim has verified, then waits. When the connection closes, it calls `EndSession`.
  - `func ServeHook(l net.Listener, admit func(gate.Admission) error)` and `func ServeOwner(l net.Listener, h OwnerHandler)`, where `OwnerHandler` has one method per op.
  - `func Dial(path string) (*Client, error)` with `Do(Request) (Reply, error)` and `Exec(ctx) (release func(), err error)`.

- [ ] **Step 1: Write the failing tests** against real Unix sockets in `t.TempDir()`:
  - `TestAdmitShutRefuses`
  - `TestExecSessionEndsOnClose`: Exec, then Phase is OwnerHeld. Call `release()`, and the handler sees EndSession.
  - `TestTwoExecSessions`: the machine stays OwnerHeld until both have closed.
  - `TestHookOpsRefusedOnOwnerSocket`: `admit` on the owner socket returns an error.
- [ ] **Step 2: Run** `go test ./internal/agent/api/` and expect compile failures.
- [ ] **Step 3: Implement.** The daemon sets socket modes and the group, not this package.
- [ ] **Step 4: Run** `go test -race ./internal/agent/api/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: hook and owner socket API"`

### Task 10: The hook and the NRI second check

**Files:**
- Create: `internal/agent/hook/hook.go`, `internal/agent/hook/hook_test.go`, `internal/agent/nriplugin/plugin.go`, `internal/agent/nriplugin/plugin_test.go`

**Interfaces:**
- Consumes: `api.Dial`, `gate.Gate`.
- Produces: `func Decide(state io.Reader, exempt map[string]bool, admit func(api.Request) (api.Reply, error)) error`, where nil means allow. `func NewPlugin(g *gate.Gate, exempt map[string]bool) *Plugin`, which implements NRI `StartContainer` (refuse while shut), `PostStartContainer` and `RemoveContainer` (both settle), and `Run(ctx, socket string)`.

- [ ] **Step 1: Write the failing tests:**
  - `TestDecideSandboxAllowed`, `TestDecideExemptNamespaceAllowed` and `TestDecideNonCRIAllowed`: `admit` is never called.
  - `TestDecideAgentUnreachableRefuses`: `admit` errors, so Decide errors.
  - `TestDecideRefusedRefuses`.
  - `TestPluginRefusesWhileShut` and `TestPluginSettlesOnPostStart`.
- [ ] **Step 2: Run** `go test ./internal/agent/hook/ ./internal/agent/nriplugin/` and expect compile failures.
- [ ] **Step 3: Implement**, starting from `spike/gate/hook.go` and `spike/gate/nri.go`.
- [ ] **Step 4: Run** `go test -race ./internal/agent/hook/ ./internal/agent/nriplugin/` and expect PASS.
- [ ] **Step 5: Commit** `git commit -m "agent: OCI hook decision and NRI second check"`

### Task 11: NVML backend

**Files:**
- Create: `internal/agent/gpu/nvml/nvml.go`, `internal/agent/gpu/nvml/nvml_test.go`

**Interfaces:**
- Produces: `func Open() (gpu.GPU, func(), error)` implementing `gpu.GPU` with `github.com/NVIDIA/go-nvml`. `Processes` merges compute and graphics process lists, setting `Compute`. `DisplayActive` comes from `GetDisplayActive`. `func DriverMismatch(procRoot, userspaceVersion string) (bool, error)` compares the kernel module version in `<procRoot>/driver/nvidia/version` with the version NVML reports. The owner loop in Task 8 calls it each poll and sets or clears the `DriverMismatch` hold.

- [ ] **Step 1: Write the tests.** `TestOpenWithoutDriver`: on a machine without `libnvidia-ml.so.1`, `Open` returns an error and doesn't panic. It is skipped when the library is present. `TestDriverMismatch`: a fixture `version` file with `Kernel Module  570.86.15` against `570.124.06` gives `true`, and against `570.86.15` gives `false`.
- [ ] **Step 2: Run** `go test ./internal/agent/gpu/nvml/` and expect compile failures.
- [ ] **Step 3: Implement.** This needs cgo, and `scav` is built with `CGO_ENABLED=1`.
- [ ] **Step 4: Run** `go test ./internal/agent/gpu/nvml/` and expect PASS (or SKIP with a driver present).
- [ ] **Step 5: Commit** `git commit -m "agent: NVML backend"`

### Task 12: Daemon, CLI and the `scav` binary

**Files:**
- Create: `internal/agent/daemon/daemon.go`, `internal/agent/daemon/daemon_test.go`, `internal/cli/cli.go`, `internal/cli/cli_test.go`, `cmd/scav/main.go`

**Interfaces:**
- Consumes: every package above.
- Produces:
  - `type Config struct { StatePath, HookSocket, OwnerSocket, CRISocket, NRISocket, ProcRoot, CgroupRoot string; Exempt map[string]bool; GPU gpu.GPU; Clock func() time.Time }` and `func Run(ctx context.Context, c Config) error`.
  - Startup order: load the machine; if it's not Lending, run one kill-and-verify pass over tenants; open the hook socket, then the owner socket; start the owner loop, the settle loop, the reaper and the NRI plugin; call `Machine.Start()` last.
  - The reaper runs every second while the gate is shut and stops any running tenant that isn't in flight. It's cleanup, not the barrier.
  - `scav agent` flags: `--gpu=nvml|fake-mirror` (default `nvml`) and `--nri=<socket>` (default empty, meaning off). `scav hook` reads state on stdin. Owner commands use `internal/cli`.
  - `scav exec -- CMD` calls `Client.Exec`, runs CMD as the calling user with stdio attached, then releases and exits with CMD's exit code.

- [ ] **Step 1: Write the failing tests:**
  - `TestStartupReapsBeforeOpeningGate`: a persisted Owner hold and a running tenant on the fake runtime mean the tenant is stopped before the owner socket accepts.
  - `TestExecExitCode` in `internal/cli`: `scav exec -- sh -c 'exit 3'` against a test server exits 3.
  - `TestExecReleasesOnSignal`: the CLI process gets SIGINT, the connection closes and the session ends.
  - `TestReaperKillsWhileShut`: with an Admin hold set, a tenant that shows up running and isn't in flight is stopped within 2 s. With the gate open, nothing is stopped.
- [ ] **Step 2: Run** `go test ./internal/agent/daemon/ ./internal/cli/` and expect compile failures.
- [ ] **Step 3: Implement.** CLI messages follow the user's style: `machine is yours`, `reclaim failed: <reason>`, `released, lending again in 10 minutes`.
- [ ] **Step 4: Run** `go test -race ./...` and expect PASS. Then `CGO_ENABLED=1 go build -o bin/scav ./cmd/scav` builds.
- [ ] **Step 5: Commit** `git commit -m "agent: daemon wiring, owner commands and the scav binary"`

### Task 13: Integration harness and acceptance tests

**Files:**
- Create: `deploy/k3s/scav-gate.toml`, `deploy/k3s/gen-base-spec.sh`, `test/integration/harness.go`, `test/integration/agent_test.go`, `test/integration/README.md`
- Delete: `spike/gate/` once these pass. Its findings stay in git history.

**Interfaces:**
- Consumes: the `scav` binary, `deploy/k3s/*`.
- Produces: `go test -tags integration ./test/integration/`, gated on `SCAV_IT_IMAGES` (the air-gap images dir) and Docker. The harness starts one k3s v1.37.3+k3s1 node with the drop-in and base spec, runs `scav agent --gpu=fake-mirror --nri=/var/run/nri/nri.sock`, and exposes `Kubectl(args...)`, `Scav(args...)`, `StartedAfter(t time.Time) []string` and `RestartNode()`.

- [ ] **Step 1: Write the failing tests**, one per acceptance test the fake GPU can cover. Pass conditions are copied from the design:

```go
func TestExecWithBorrowerFillingCard(t *testing.T)    // 1: 20 runs, owner's command starts every time; log latencies
func TestUnannouncedHostJob(t *testing.T)             // 2: fake host process appears; card free, Phase OwnerHeld
func TestReclaimWithKubeletStopped(t *testing.T)      // 3: kill the k3s process, reclaim still verifies
func TestStartHeldAfterHook(t *testing.T)             // 4: /run/scav/hook-delay test file; container killed or refused before handover
func TestAgentRestartAndReboot(t *testing.T)          // 5: StartedAfter(shut) is empty through agent restart and RestartNode
func TestSidecarRestartDuringHold(t *testing.T)       // 6: restartPolicy Always pod with a native sidecar; every restart refused
func TestOwnerMemoryAlreadyOnCard(t *testing.T)       // 7: fake owner process with 8 GiB before reclaim; verification passes
```

- [ ] **Step 2: Run** `SCAV_IT_IMAGES=<dir> go test -tags integration ./test/integration/` and expect FAIL until the harness exists.
- [ ] **Step 3: Implement the harness** from `spike/gate/node/up.sh` and `spike/gate/tests/lib.sh`. The hook delay file stays a test-only hook in `internal/agent/hook`, read only when it exists.
- [ ] **Step 4: Run the integration suite** and expect all seven to PASS.
- [ ] **Step 5: Commit** `git commit -m "test: integration harness and agent acceptance tests 1 to 7"`
