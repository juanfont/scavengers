# Controller and Quota Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Kueue quota follows the cards machines are lending, held machines are tainted, and an owner reclaim costs a Job no retry.

**Architecture:** Joined agents report to the server over the tailnet every few seconds, signed with their incarnation key, and send an extra report the moment a reclaim has its list of tenants. A controller inside `scav-server` turns the reports, the portal's records and the Nodes into desired state: Kueue objects per team and class, a taint on every node that isn't lending, and a `scav.dev/Reclaimed` condition on pods a reclaim killed. The report answer carries what only the server knows: an admin hold and the pods still bound to the node. The agent never waits on any of it.

**Tech Stack:** Go 1.27.4, k8s.io/client-go v0.37.3 (already in go.mod), Kueue v0.21.0 through unstructured objects (no Kueue Go module), k3s v1.37.3+k3s1, tsnet from Headscale main's pin, juango-derived portal.

**Spec:** Project Scavengers design doc, https://claude.ai/artifact/S7ExymKz3PSYz2tto1rE8q, sections Ownership and quota, Reclaim, When things fail, Operating it. Findings: `spike/kueue/FINDINGS.md`.

## Global Constraints

- Kueue v0.21.0, API `kueue.x-k8s.io/v1beta2`, cohort field `cohortName`, cohort name `org`.
- Kueue configuration exactly as in `spike/kueue/FINDINGS.md`: `waitForPodsReady {timeout: 120s, recoveryTimeout: 30s, requeuingStrategy {timestamp: Eviction, backoffBaseSeconds: 5, backoffMaxSeconds: 60}}`, `manageJobsWithoutQueueName: true`, `managedJobsNamespaceSelector {matchLabels {scav.dev/tenant: "true"}}`, fair sharing with `[LessThanOrEqualToFinalShare, LessThanInitialShare]`, integrations `batch/job`.
- One ResourceFlavor per class, named after the class, `nodeLabels: {node-restriction.kubernetes.io/scav-gpu-class: <class>}`.
- One ClusterQueue per team, named after the team, in cohort `org`, `namespaceSelector` matching `scav.dev/team: <team>`, covering `cpu`, `memory`, `nvidia.com/gpu`, every configured class listed as a flavor (zero quota where the team lends none of it), `preemption {reclaimWithinCohort: Any, withinClusterQueue: LowerPriority}`, `flavorFungibility {whenCanPreempt: MayStopSearch}`.
- One Namespace per team, named after the team, labelled `scav.dev/tenant: "true"` and `scav.dev/team: <team>`, with a LocalQueue named `default` pointing at the team's ClusterQueue.
- Pod condition type `scav.dev/Reclaimed`, status `True`, reason `Reclaimed`.
- Held taint `scav.dev/held=true:NoSchedule`. The pending taint `scav.dev/pending` stays as it is.
- Agent API on the server's tailnet node, port 7443, plain HTTP inside WireGuard, every request signed with `joinproto.Sign` and the incarnation key. Paths `/v1/report`.
- Report interval 5 s. A report is fresh for 15 s. Unreconciled-work threshold 5 min, equal to the default not-ready toleration.
- Field manager `scav-controller` for every server-side apply.
- The controller never deletes a Namespace, ClusterQueue, LocalQueue or ResourceFlavor.
- AGENTS.md rules bind. The agent holds no Kubernetes credential. Reclaim never waits on the server, the tailnet or a report. A hold change is written to disk before it takes effect.
- Writing style from AGENTS.md for every message, comment and doc.

## Review Focus

- **A report from a pending, retired or unknown incarnation, or a replayed one.** Refused with 401, and it never counts toward quota or marks a pod. Tests in Task 3.
- **A node naming pods that aren't bound to it as reclaimed.** Those pods are left alone, so one machine can't spare another's Jobs a retry. Test in Task 8.
- **The server restarting.** Quota and taints stay as they are until the warm-up ends, so a restart never drops every team to zero. Test in Task 7.
- **The server unreachable during a reclaim.** The reclaim takes as long as it does with the server up, and the agent sends nothing late that marks a pod after its retry was counted. Test in Task 4.
- **A machine with no team, or a class missing from the config.** It lends nothing to anyone, and the portal says why. Tests in Tasks 1 and 7.

## Decisions this plan makes

- Teams and classes are lists in the server config. A machine gets one team at `machine add`. Mapping OIDC groups to teams for users comes with the admission plan.
- CPU and memory quota is the sum of the lending nodes' allocatable, which already has the owner's kubelet reservation taken out, instead of a separate budget record.
- Quota drops as soon as a report goes stale, at 15 s, not at the 5 minute pod eviction. Lowering quota never evicts anything, so this only stops new admissions sooner.
- Reclaimed pods are reported after settle and before kill, on their own goroutine. The Kueue spike showed a mark before the kill works.
- Left for later plans: the slot size check and the retired-node authorization webhook (admission), the unknown-version hold and `hold --all --drain` (release tooling), reporting pods killed by the startup reclaim, and the donor-tailnet warm-up in the integration harness, which can take up to about 2 minutes and makes runs flaky.

---

### Task 1: Teams and classes in config and machine records

**Files:**
- Modify: `internal/server/types/config.go`, `config.example.yml`, `internal/server/database/sql/schema.sql`, `internal/server/enrol/store.go`, `cmd/scav-server/cli/machine.go`, `internal/server/api/machines.go`, `web/src` (Add machine form and Machines table)
- Test: `internal/server/types/config_test.go`, `internal/server/enrol/store_test.go`, `internal/server/api/machines_test.go`, `cmd/scav-server/cli/machine_test.go`

**Interfaces:**
- Produces: `types.Config.Teams []types.Team` with `Team{Name, Group string}`; `types.Config.Classes []string`; `enrol.Machine.Team string` (`db:"team" json:"team"`); `Store.CreateMachine(ctx, owner, class, team string)`; `Store.SetTeam(ctx, machineID, team string) error`.

- [ ] **Step 1:** Tests. `TestConfigTeams`: names must match `^[a-z0-9][a-z0-9-]{0,62}$`, be unique, and not be a reserved namespace (`default`, `kube-system`, `kube-public`, `kube-node-lease`, `kueue-system`). `TestConfigClasses`: same pattern, unique, at least one. `TestCreateMachineTeamAndClass`: an unknown team or class gives `ErrBadRequest`, and an empty team is allowed and stored as `""`. `TestSetTeam`. API test: `POST /api/machines` takes `team`, and an owner can only pick a team when they're an admin or the team is in their groups. The group check is a stub returning true until the admission plan brings groups, with a comment saying so. CLI test: `machine add --owner --class --team`.
- [ ] **Step 2:** Run them and see them fail.
- [ ] **Step 3:** Implement. Schema `ALTER TABLE machines ADD COLUMN team TEXT NOT NULL DEFAULT ''`, idempotent the way the schema README says. `machine team <id> <team>` sets it from the CLI. The portal form gets a team select from `/api/teams` (configured names only), and the table a Team column.
- [ ] **Step 4:** Run them and see them pass. `go test -race ./internal/server/... ./cmd/scav-server/...`, `cd web && npm test`.
- [ ] **Step 5:** Commit `server: teams and classes from config, a team per machine`.

### Task 2: The report protocol

**Files:**
- Create: `internal/joinproto/report.go`, `internal/joinproto/report_test.go`

**Interfaces:**
- Produces:
  - `type PodRef struct { Namespace, Name, UID string }` with JSON tags `namespace`, `name`, `uid`.
  - `type Report struct { NodeName string; Phase string; Holds []string; GPUs int; Version string; Reclaimed []PodRef; Seq uint64 }` with snake_case tags. `Seq` counts up per agent start, so the server can drop an older report that arrives after a newer one.
  - `type ReportAnswer struct { AdminHold bool; AdminNote string; LivePods []string }` with `LivePods` the pod UIDs bound to the node, and nil when the server couldn't list them.
  - `const ReportPath = "/v1/report"` and `const AgentAPIPort = 7443`.

- [ ] **Step 1:** Test `TestReportRoundTrip` (JSON names fixed) and `TestReportSigned`: `Sign` then `Verify` over `ReportPath` passes, a changed body fails, a 61 s old one fails.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement. **Step 4:** Pass.
- [ ] **Step 5:** Commit `agent, server: the report protocol`.

### Task 3: The agent API on the server's tailnet node

**Files:**
- Create: `internal/server/agentapi/agentapi.go`, `internal/server/agentapi/status.go`, tests beside them
- Modify: `internal/server/tailnet/node.go`, `internal/server/tailnet/policy.go`, `internal/server/app.go`, `internal/server/types/config.go`

**Interfaces:**
- Consumes: `enrol.Store` lookups by public key, `joinproto.Report`, `joinproto.ReportAnswer`, `joinproto.Verify`.
- Produces:
  - `agentapi.Status` holds the last report per incarnation: `type Seen struct { Report joinproto.Report; At time.Time; Incarnation enrol.Incarnation }`, `func (s *Status) Get(incarnationID string) (Seen, bool)`, `func (s *Status) All() []Seen`, `func (s *Status) Started() time.Time` (when this server process began accepting reports).
  - `agentapi.Handler(store, status, answers AnswerFunc, onReclaim func(Seen)) http.Handler` with `type AnswerFunc func(ctx, Seen) joinproto.ReportAnswer`.
  - `func (t *Tailnet) ServeAgentAPI(ctx, h http.Handler) error` listens on the server node's port 7443 and is stopped by `Close`.
  - Policy: `tag:scav-node` may reach `tag:scav-server:6443` and `tag:scav-server:7443`, nothing else.

- [ ] **Step 1:** Tests.
  - `TestReportAccepted`: an active incarnation's signed report is stored with the server's receive time, and the handler answers 200 with the JSON from `AnswerFunc`.
  - `TestReportRefused`: unsigned, bad signature, stale timestamp, a pending, retired or unknown incarnation, or a report signed by another incarnation's key all get the same 401 body and store nothing.
  - `TestReportOlderSeqDropped`: a lower `Seq` than the stored one, from the same agent start, isn't stored. A restart is detected by `Seq` going back to 1 and is stored.
  - `TestReportBodyLimit`: more than 64 KiB gets 413.
  - `TestReclaimCallback`: a report with `Reclaimed` calls `onReclaim` before the answer is written.
  - The compiled-filter test from the server plan now also allows node to server on 7443 and still refuses node to node.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement and wire it in `app.go` after `ServeAPI`, with a supervisor entry like the other loops. The incarnation is found by the report's `NodeName` with `Store.IncarnationByNode`, then the signature is checked against its public key, as `/api/leave` does.
- [ ] **Step 4:** Pass. **Step 5:** Commit `server: the agent API on the tailnet`.

### Task 4: The agent reports

**Files:**
- Create: `internal/agent/report/report.go`, `internal/agent/report/report_test.go`
- Modify: `internal/agent/runtime/runtime.go` (pod UID), `internal/agent/reclaim/reclaim.go` (tenants callback), `internal/agent/daemon/joined.go`, `internal/agent/daemon/daemon.go`, `cmd/scav` flags

**Interfaces:**
- Consumes: `joinproto.Report`, `ReportAnswer`, `Sign`, the joined daemon's tsnet node, `join.State.ServerTailnetIP`.
- Produces:
  - `runtime.Container.PodUID string`, read from the CRI label `io.kubernetes.pod.uid`. For cgroup-only kills, it's parsed from the `pod<uid>` part of the cgroup path, with underscores turned back into dashes.
  - `reclaim.Deps.OnTenants func([]runtime.Container)`, called once with the tenants found after settle and before kill. It must not block. A nil value is allowed.
  - `report.Reporter` with `New(cfg Config) *Reporter`, `Run(ctx) error`, `Reclaimed(pods []joinproto.PodRef)` (non-blocking, sends at once on its own goroutine, three attempts within 2 s, then drops them), `Answers() <-chan joinproto.ReportAnswer`. `Config{Interval time.Duration; Snapshot func() joinproto.Report; Post func(ctx, body []byte) ([]byte, error)}`.
  - `scav agent --report-interval` (default 5s).

- [ ] **Step 1:** Tests.
  - `TestReporterInterval`: posts every interval with a rising `Seq`.
  - `TestReclaimedSentAtOnce`: `Reclaimed` posts within 50 ms, with the pods, while the periodic loop is mid-wait.
  - `TestReclaimedNeverBlocks`: with `Post` hanging, `Reclaimed` returns in under 1 ms, and after 2 s the pods are dropped and never sent later.
  - `TestReclaimUnaffectedByServer`: a daemon test, with the server unreachable, reclaims in the same time as with no reporter (within 20 ms), and the reclaim result is unchanged.
  - `TestPodUIDFromCgroup`, covering the systemd and cgroupfs path shapes.
  - `TestOnTenantsBeforeKill`: the callback sees every tenant, before the first Stop.
- [ ] **Step 2:** Run and fail.
- [ ] **Step 3:** Implement. `Post` dials `ServerTailnetIP:7443` through the tsnet node with a 2 s timeout. The snapshot takes phase and holds from `machine`, the GPU count from `gpu.Devices`, and the version from the build. Joined mode only. A machine that isn't joined runs no reporter.
- [ ] **Step 4:** Pass. **Step 5:** Commit `agent: report to the server, and send reclaimed pods at once`.

### Task 5: The agent acts on the answer

**Files:**
- Modify: `internal/agent/machine/machine.go`, `internal/agent/state/state.go`, `internal/agent/daemon/joined.go`, `cmd/scav` flags
- Test: `internal/agent/machine/machine_test.go`, `internal/agent/daemon/joined_test.go`

**Interfaces:**
- Consumes: `report.Reporter.Answers()`, `joinproto.ReportAnswer`.
- Produces:
  - `machine.SetAdmin(on bool, note string) error`, which persists before effect, does nothing if already in that state, and reclaims when it turns on while lending, like a pause.
  - `state.State.LastExchange time.Time`, the last successful report round trip, persisted.
  - `machine.Reconcile(ctx, live map[string]bool) error`: kills every tenant container whose `PodUID` isn't in `live`, verifies as a reclaim does, then clears `UnreconciledWork`. If verification fails it leaves the hold and logs.
  - `scav agent --unreconciled-after` (default 5m) and `--cooldown` (default 10m, the existing constant becomes the default).
- Rules:
  - If no exchange has succeeded for `--unreconciled-after`, the agent sets `UnreconciledWork`. That covers the daemon running, and startup when `LastExchange` on disk is older.
  - The first answer after that with a non-nil `LivePods` runs `Reconcile`. A nil `LivePods` leaves the hold.

- [ ] **Step 1:** Tests: `TestAdminHoldFromAnswer` (set, persisted before the gate moves, cleared by a later answer, never clears another hold), `TestUnreconciledSetWhenSilent`, `TestUnreconciledSetAtStartFromDisk`, `TestReconcileKillsOrphans` (the container whose pod UID isn't live is killed, the live one stays, the hold clears), `TestReconcileNilLiveKeepsHold`, `TestCooldownFlag`.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement. **Step 4:** Pass.
- [ ] **Step 5:** Commit `agent: admin hold and unreconciled work from the server's answer`.

### Task 6: Kueue objects per team and class

**Files:**
- Create: `internal/server/controller/kueue.go`, `internal/server/controller/kueue_test.go`, `deploy/kueue/kueue-v0.21.0.yaml` (from `spike/kueue/cluster/kueue-v0.21.0.yaml`), `deploy/kueue/README.md`

**Interfaces:**
- Produces:
  - `controller.Desired` with `Namespaces, LocalQueues, ClusterQueues, Flavors []*unstructured.Unstructured`, from `func KueueObjects(teams []types.Team, classes []string, quota Quota) Desired`.
  - `type Quota map[string]map[string]Amount`, keyed team then class, with `type Amount struct { GPUs int64; CPU, Memory resource.Quantity }`.
  - `func ApplyKueue(ctx, dyn dynamic.Interface, d Desired) error`, a server-side apply with manager `scav-controller` and force. The order is flavors, cluster queues, namespaces, local queues.
  - `func HoldAll(ctx, dyn, on bool) error`, which sets `spec.stopPolicy` to `Hold` or `None` on every team ClusterQueue.

- [ ] **Step 1:** Tests on the pure builder. Every Global Constraints value is asserted literally, and every team lists every class. `TestKueueObjectsValidate` applies them to a fake dynamic client and reads them back. The CRD validation itself is covered by the end-to-end test in Task 10.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement. **Step 4:** Pass.
- [ ] **Step 5:** Commit `server: Kueue objects per team and class`.

### Task 7: Lending, quota and the held taint

**Files:**
- Create: `internal/server/controller/controller.go`, `internal/server/controller/lending.go`, tests beside them
- Modify: `internal/server/app.go`

**Interfaces:**
- Consumes: `agentapi.Status`, `enrol.Store` (active incarnations with machine, team and class), the Node lister (shared with the binder or its own informer), Leases in `kube-node-lease`, `KueueObjects`, `ApplyKueue`.
- Produces:
  - `func Lending(m MachineView, now time.Time) (bool, string)`, a pure function returning whether the machine lends and, if not, why. It lends only if all of these hold: the incarnation is active and approved, the team and class are configured, a report is fresh (≤ 15 s), its phase is `lending`, the Node exists and is Ready, and its Lease was renewed within 40 s.
  - `MachineView` gathers those facts plus `Allocatable corev1.ResourceList` and `GPUs int`.
  - `func QuotaFrom(views []MachineView, now) Quota`, summing `GPUs` and the Node's allocatable CPU and memory over lending machines.
  - `controller.Controller` with `Run(ctx) error`, which reconciles every 2 s and on each report.
    - It applies the Kueue objects.
    - It adds the held taint to a joined node that doesn't lend and removes it when it does. Untainted nodes that aren't Scav's are never touched.
    - It sets the annotations `scav.dev/machine` and `scav.dev/owner` on each bound Node.
  - Warm-up: for `max(15 s, 3 × report interval)` after `Status.Started()`, the controller applies nothing.

- [ ] **Step 1:** Tests.
  - A table test for `Lending`, one row per reason, the reason text asserted.
  - `TestQuotaFrom`: two teams, two classes, a held machine left out, a team with nothing.
  - `TestWarmupLeavesQuota`: no apply before the warm-up ends, then one apply.
  - `TestHeldTaint`: added for owner-held, quarantined, stale and NotReady, removed on return, and not touched on a node with no incarnation.
  - `TestNoTeamLendsNothing`.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement and start it from `app.go` next to the binder. **Step 4:** Pass.
- [ ] **Step 5:** Commit `server: quota follows lending machines, held nodes are tainted`.

### Task 8: Marking reclaimed pods

**Files:**
- Create: `internal/server/controller/reclaimed.go`, `internal/server/controller/reclaimed_test.go`
- Modify: `internal/server/app.go` (wire as `onReclaim`), the server's RBAC if any (k3s admin kubeconfig needs none)

**Interfaces:**
- Consumes: `agentapi.Seen` with `Report.Reclaimed`.
- Produces: `func MarkReclaimed(ctx, client kubernetes.Interface, node string, pods []joinproto.PodRef) (marked int, err error)`.
  - For each pod it gets it by namespace and name, and skips it unless the UID matches and `spec.nodeName == node`.
  - It patches status with the condition (type `scav.dev/Reclaimed`, status `True`, reason `Reclaimed`, message `reclaimed by the machine's owner`) and `lastTransitionTime` now.
  - It runs before the agent's answer is written. It logs each pod and the time from receipt to patch.

- [ ] **Step 1:** Tests with a fake clientset: marked, wrong node skipped, wrong UID skipped, missing pod skipped, an existing condition left as it was without a second patch.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement. **Step 4:** Pass.
- [ ] **Step 5:** Commit `server: mark the pods a reclaim killed`.

### Task 9: Admin hold, hold all, and the Machines page

**Files:**
- Modify: `internal/server/database/sql/schema.sql`, `internal/server/enrol/store.go`, `cmd/scav-server/cli` (new `hold.go`), `internal/server/api/machines.go`, `internal/server/app.go` (the `AnswerFunc`), `web/src` (Machines page)
- Test: beside each

**Interfaces:**
- Produces:
  - `machines.admin_hold_note TEXT` (NULL means no hold) and a `settings` row `global_hold`.
  - `Store.SetAdminHold(ctx, machineID, note string, on bool) error`.
  - `Store.GlobalHold(ctx) (bool, error)` and `Store.SetGlobalHold(ctx, on bool) error`.
  - CLI: `scav-server machine hold <id> --note`, `machine release <id>`, `scav-server hold --all`, `scav-server release --all`. Each is audited the way `machine retire` is.
  - The `AnswerFunc` fills `AdminHold` and `AdminNote` from the machine, and `LivePods` from the pods whose `spec.nodeName` is the node. `LivePods` is nil when listing fails.
  - The controller calls `HoldAll` from `GlobalHold` on every reconcile.
  - `GET /api/machines` gains `phase`, `holds`, `last_report` and `lending_reason` from `controller.Lending`.
  - The Machines page shows them, with admin Hold and Release buttons behind a confirm.

- [ ] **Step 1:** Tests: store round trips, CLI commands, the answer built from a held machine, `LivePods` nil on a list error, the API fields, and the web component showing a held machine's reason.
- [ ] **Step 2:** Run and fail. **Step 3:** Implement. **Step 4:** Pass.
- [ ] **Step 5:** Commit `server, web: admin hold, hold all, and machine state on the portal`.

### Task 10: End to end

**Files:**
- Modify: `test/integration/harness.go`, `test/integration/server_test.go` or a new `test/integration/controller_test.go`, `.github/workflows/integration.yml`, `test/integration/README.md`, `AGENTS.md` (test counts)

**Interfaces:**
- Harness:
  - Installs `deploy/kueue/kueue-v0.21.0.yaml` on the server and waits for the Kueue webhook to answer. The air-gapped run uses `kueue.tar`, CI pulls.
  - Configures teams `team-a` and `team-b` and class `fake-1g`.
  - Adds the agent's machine to `team-a`.
  - Gives the agent node one `nvidia.com/gpu` through a status patch, the way the Kueue spike did, and logs that it's a test-only step.
  - Starts the agent with `--report-interval 1s --cooldown 5s --unreconciled-after 20s`.

- [ ] **Step 1:** Write the tests, each with a positive control.
  - `TestQuotaFollowsLending`: after approval, `team-a`'s ClusterQueue has `nvidia.com/gpu` nominal 1 and `team-b`'s has 0. After `scav reclaim` it goes to 0 and the node carries the held taint within 5 s. After `scav release` and the cooldown it's back to 1 with no taint.
  - `TestReclaimCostsNoRetry`:
    - A `team-a` Job with `backoffLimit: 0` and the `podFailurePolicy` rule `{action: Ignore, onPodConditions: [{type: scav.dev/Reclaimed}]}` runs on the agent.
    - After `scav reclaim`, the pod carries the condition, the Job has no Failed condition after 30 s, and a replacement pod exists.
    - Positive control: the same Job without the rule fails after the reclaim.
  - `TestStaleReportTaints`: with the agent stopped, the node is tainted and the quota is 0 within 20 s. Started again, both come back.
  - `TestAdminHoldReachesAgent`: `machine hold` puts the `admin` hold in the agent's state and the machine quarantined. `machine release` clears it.
  - `TestUnreconciledWorkReconciles`:
    - Block the agent's tailnet with an iptables drop on its UDP to the server, for 25 s.
    - Delete the tenant pod with `--force --grace-period=0` while its container keeps running.
    - Unblock. The agent sets `unreconciled-work`, kills the orphan container, clears the hold, and lends again.
  - `TestHoldAll`: `hold --all` keeps a new Job unadmitted, `release --all` admits it.
- [ ] **Step 2:** Run the suite and see the new tests fail for the right reason before the last wiring, where that applies.
- [ ] **Step 3:** Make them pass. Product fixes only within the plan. Anything bigger gets reported.
- [ ] **Step 4:** Run the full integration suite, and update CI's filters and expected counts in the same commit as the tests.
- [ ] **Step 5:** Commit `test: controller and quota end to end`.

### Task 11: Docs and cleanup

**Files:**
- Modify: `README.md` (teams and classes config, Kueue install, hold commands, what the portal shows), `AGENTS.md` (layout: `internal/server/agentapi`, `internal/server/controller`, `internal/agent/report`), `config.example.yml`
- Delete: `spike/kueue/cluster`, `spike/kueue/tests` (keep `FINDINGS.md`, and point its Running it section at git history)

- [ ] **Step 1:** Write the docs. Check every documented command against `--help`. Grep for U+2013 and U+2014.
- [ ] **Step 2:** `go build ./... && go vet ./... && go test -race ./...` and `cd web && npm run build && npm test`.
- [ ] **Step 3:** Commit `docs: controller and quota`.
