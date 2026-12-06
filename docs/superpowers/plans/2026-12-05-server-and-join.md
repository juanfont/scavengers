# Server and join. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `scav-server` that runs the cluster's control side (embedded Headscale, the portal, enrolment) and a `scav join` / `scav leave` on each machine, so a machine joins the cluster with one token and leaves cleanly.

**Architecture:** `scav-server` is a juango app in this module. It embeds Headscale from `main` and runs its own tsnet node, which serves the k3s API on the tailnet. An owner gets a single-use join token from the portal. `scav join` trades it for a tailnet key, a k3s bootstrap token and a pod range, then sets up island mode and starts the k3s agent under the Scav agent. An admin approves the enrolment and the server labels the node for tenants. `scav leave` and retirement undo all of it.

**Tech Stack:** Go 1.27.4, juango v0.5.0 (OIDC, sessions, admin, squibble SQLite, Vite/React), Headscale `main`, tsnet, k3s v1.37.3+k3s1, client-go.

**Spec:** Design doc https://claude.ai/artifact/S7ExymKz3PSYz2tto1rE8q (sections Architecture, Machines and the agent: Identity, Joining, Leaving, What retirement can't revoke; Network and storage: Reaching the cluster, Pod network; Operating a deployment). Findings: `spike/net/FINDINGS.md`, `spike/hsembed/FINDINGS.md`, `spike/gate/FINDINGS.md`. The agent plan's code is in `internal/agent`.

**Not in this plan:** Kueue and quota (controller plan), admission policies and `scav run`, agent status reports to the server, release signing. The server here only binds and labels nodes.

## Global Constraints

- One module, `github.com/juanfont/scavengers`. Binaries `scav` (agent and CLI) and `scav-server`.
- Headscale from `main` at `v0.29.1-0.20261204150413-9597398856d5`. `tailscale.com`, `github.com/tailscale/wireguard-go` and `gvisor.dev/gvisor` stay exactly at that commit's pins. Upgrade them only by upgrading Headscale.
- Nothing of Scav's tailnet touches the kernel on either side. Server and agent use tsnet.
- The API server is reached by agents at `198.18.0.1:6443`. On the agent a DNAT rule sends it to the forwarder at `127.0.0.1:16443`, which dials the server's tsnet node on port 6443.
- k3s server flags: `--flannel-backend=none --advertise-address=198.18.0.1 --tls-san=198.18.0.1 --kube-controller-manager-arg=allocate-node-cidrs=false`. Network policy stays on, as it is by default.
- Pod ranges: the server hands each incarnation a `/24` from `10.42.0.0/16`, never reused while any record holds it.
- Tailnet tags: `tag:scav-server` and `tag:scav-node`. Policy: nodes reach `tag:scav-server:6443` and nothing else. The server writes the whole policy.
- Join tokens: single use, 15 minutes, stored only as a SHA-256 hash. k3s bootstrap tokens: 10 minutes, deleted once the node has joined.
- Placement label `node-restriction.kubernetes.io/scav-gpu-class=<class>` and `node-restriction.kubernetes.io/scav-machine=<machine id>`, written by the server after an admin approves.
- Every install is a fresh incarnation with its own Ed25519 key pair and node name `scav-<machine id>-<incarnation seq>`. Requests from an agent to the server are signed with that key.
- Prose, UI copy and CLI output follow the user's style: short, plain, no em or en dashes.

## Review Focus

1. **A join token is replayed.** The second use is refused and nothing is created. Test in Task 4.
2. **The server restarts between enrolment and approval.** The pending incarnation and its tokens survive and approval still works. Test in Task 5.
3. **`scav join` fails halfway**, for example the server is unreachable after the trade. Running `scav join` again with a new token works, and `scav leave` cleans whatever the first attempt left. Test in Task 8.
4. **A retired install reconnects.** Its Node is deleted again, it gets no label, and its tailnet node stays expired. Test in Task 6.
5. **The machine already has its own Tailscale.** Joining leaves it untouched. Test in Task 10.

One design choice is untested so far: the server, not kube-controller-manager, assigns each node's pod range, and the binder writes it into `node.spec.podCIDR` after approval. Task 10's pod run and default-deny check are its proof. If kube-router's network policy misbehaves with ranges set late, stop and report it rather than work around it.

---

## File structure

```
cmd/scav-server/                 juango-generated CLI: serve, make-admin, db, machine, enrolment
internal/server/app.go           wires config, DB, tailnet, k3s, API
internal/server/types/           config struct
internal/server/database/        juango DB wrapper, sql/schema.sql
internal/server/api/             portal API (juango routes) and the enrol endpoint
internal/server/tailnet/         embedded Headscale, policy, server tsnet node, API forwarder
internal/server/k3s/             bootstrap tokens, node binding and labels, retirement
internal/server/enrol/           machines, join tokens, incarnations, pod ranges
internal/joinproto/              request and response types shared by server and agent, signing
internal/agent/join/             scav join and scav leave on the machine
internal/agent/tailnet/          tsnet forwarder inside the agent (from spike/net/fwd)
web/                             juango frontend (Vite/React)
test/integration/server_test.go  server and agent containers end to end
```

---

### Task 1: Scaffold `scav-server` with juango

**Files:** Create `cmd/scav-server/`, `internal/server/{app.go,types,database,api,tasks}`, `web/`, `config.example.yml`, and add server recipes to a root `justfile`.

**Interfaces:**
- Produces: `scav-server serve -c config.yml` serving juango's routes and `GET /api/health`; `scav-server make-admin <email>`; `internal/server/api.App` with juango's `registerRoutes()` extension point.

- [ ] **Step 1:** Run `juango init scav-server -m github.com/juanfont/scavengers -d "Scavengers server"` in a temp directory. Move the result into the repo: `cmd/scav-server` unchanged, `internal/{api,database,types,tasks}` to `internal/server/{api,database,types,tasks}`, root `app.go` to `internal/server/app.go` (package `server`), `frontend/` to `web/`. Fix imports and the frontend embed path. Keep the repo's existing `AGENTS.md`, `README.md`, `LICENSE` and `.gitignore`, and merge the generated `.gitignore` lines.
- [ ] **Step 2:** Write `TestHealth` in `internal/server/api`: a server on a temp SQLite DB answers `GET /api/health` with 200.
- [ ] **Step 3:** Run `go test ./internal/server/...` and `go build ./cmd/scav-server`, and confirm `npm run build` in `web/` produces the embedded assets.
- [ ] **Step 4:** Commit `server: scaffold scav-server with juango`.

### Task 2: Embedded Headscale and the tailnet policy

**Files:** Create `internal/server/tailnet/headscale.go`, `policy.go`, `tailnet_test.go`.

**Interfaces:**
- Consumes: Headscale `config.Load` or `config.Default`, `hscontrol.NewHeadscale(ctx, cfg)`, `Serve(ctx)`, `GetState()`.
- Produces: `type Config struct { ServerURL, ListenAddr, DataDir, TLSCertFile, TLSKeyFile, STUNAddr string }`, `func Start(ctx context.Context, c Config) (*Tailnet, error)`, `func (t *Tailnet) NodeKey(ctx context.Context, reusable bool, tags []string, ttl time.Duration) (string, error)`, `func (t *Tailnet) ExpireNode(ctx context.Context, hostname string) error`, `func Policy() []byte`.

- [ ] **Step 1: Write the failing tests.** `TestStartAndKey`: Start on temp dirs with insecure TLS (set `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`), then `NodeKey` returns a key. `TestPolicyAllowsOnly6443`: decode `Policy()`, which has exactly one rule, from `tag:scav-node` to `tag:scav-server:6443`. `TestRestartKeepsState`: start, stop, start on the same dir, and a key minted before the restart still works.
- [ ] **Step 2:** Run the tests and expect them to fail.
- [ ] **Step 3: Implement.** Build the Headscale config from `Config`: embedded DERP and STUN on, `automatically_add_embedded_derp_region: true`, policy mode file pointing at a file the server writes from `Policy()`, tag owners giving both tags to the server. Users: one Headscale user `scav`. Node keys are single use unless `reusable`, tagged as asked, expiring after `ttl`.
- [ ] **Step 4:** Run `go test -race ./internal/server/tailnet/` and expect PASS.
- [ ] **Step 5:** Commit `server: embedded Headscale and tailnet policy`.

### Task 3: The server's tsnet node and API forwarder

**Files:** Create `internal/server/tailnet/node.go`, `node_test.go`.

**Interfaces:**
- Produces: `func (t *Tailnet) ServeAPI(ctx context.Context, upstream string) (ip netip.Addr, err error)`. It joins the tailnet as `scav-server` with `tag:scav-server`, listens on tailnet port 6443, and forwards each connection to `upstream` (default `127.0.0.1:6443`). It returns the node's tailnet IPv4.

- [ ] **Step 1:** Write `TestServeAPIForwards`: an upstream TCP echo server, `ServeAPI` pointed at it, and a second tsnet node joining with `NodeKey(…, []string{"tag:scav-node"})` that dials `ip:6443` and gets the echo. Per-attempt dial timeouts of 3 s with retry, as the findings require.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement. Use a fixed tsnet UDP port distinct from 41641.
- [ ] **Step 4:** Run `go test -race ./internal/server/tailnet/` and expect PASS.
- [ ] **Step 5:** Commit `server: tsnet node serving the k3s API on the tailnet`.

### Task 4: Enrolment records and the enrol endpoint

**Files:** Create `internal/server/enrol/{store.go,podrange.go,store_test.go}`, `internal/joinproto/{proto.go,sign.go,proto_test.go}`, add tables to `internal/server/database/sql/schema.sql`, add routes to `internal/server/api`.

**Interfaces:**
- Produces:
  - Tables `machines(id, owner_email, class, created_at, retired_at)`, `join_tokens(hash, machine_id, expires_at, used_at)`, `incarnations(id, machine_id, seq, node_name, public_key, pod_cidr, state, created_at, approved_at, tombstoned_at)`, where `state` is `pending`, `active` or `retired`.
  - `joinproto.EnrolRequest{Token string; PublicKey []byte; Hostname string}`, `joinproto.EnrolResponse{MachineID, NodeName, PodCIDR, TailnetKey, ServerTailnetIP, K3sToken, APIAddress string}`.
  - `joinproto.Sign(priv ed25519.PrivateKey, body []byte, now time.Time) http.Header` and `joinproto.Verify(pub ed25519.PublicKey, h http.Header, body []byte, now time.Time) error`, valid for 60 s.
  - `POST /api/enrol` (unauthenticated, rate-limited per IP), `POST /api/machines` (signed-in owner; returns the token once), `GET /api/machines` (owner sees theirs, admin sees all).
- Consumes: `tailnet.NodeKey`, and `k3s.CreateBootstrapToken` from Task 5 behind an interface so this task can be tested with a fake.

- [ ] **Step 1: Write the failing tests:**
  - `TestTokenSingleUse` (Review Focus 1): enrol succeeds once; a second enrol with the same token returns 403 and creates no incarnation.
  - `TestTokenExpires`: a token 16 minutes old is refused.
  - `TestTokenStoredHashed`: the raw token never appears in the database.
  - `TestPodRangesUnique`: 300 incarnations get distinct `/24`s within `10.42.0.0/16`, and retired ones don't free their range.
  - `TestSignVerify`: a valid signature passes, and a tampered body, a wrong key or a 61 s old timestamp fail.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3: Implement.** Token consumption, incarnation creation and range allocation happen in one SQL transaction. The tailnet key is single use, tagged `tag:scav-node`, with a 15-minute expiry. Tokens are 32 random bytes, base32-encoded, prefixed `scav_`.
- [ ] **Step 4:** Run `go test -race ./internal/server/... ./internal/joinproto/` and expect PASS.
- [ ] **Step 5:** Commit `server: machines, single-use join tokens and the enrol endpoint`.

### Task 5: k3s side: bootstrap tokens, approval, binding and labels

**Files:** Create `internal/server/k3s/{tokens.go,binder.go,k3s_test.go}`, add approval routes and the `scav-server enrolment approve <machine>` command.

**Interfaces:**
- Produces: `func CreateBootstrapToken(ctx, ttl time.Duration, description string) (token string, id string, err error)` and `DeleteBootstrapToken(ctx, id string) error`, both running the configured `k3s` binary. `type Binder struct{…}` with `Run(ctx)` watching Nodes through client-go. `POST /api/machines/{id}/approve` (admin mode).
- Binder behaviour:
  - A Node named like a pending or active incarnation stays unlabelled until approved. Once approved, it sets `node.spec.podCIDR` to the incarnation's range if empty, writes the two placement labels and deletes that incarnation's bootstrap token.
  - A Node whose name belongs to a retired incarnation is deleted.
  - Nodes the server doesn't know are left alone.

- [ ] **Step 1: Write the failing tests** with a fake clientset and a fake k3s runner:
  - `TestApproveLabels`: the node appears, there's no label until approval, and after approval both labels are set and the token deleted.
  - `TestRetiredNodeDeleted`.
  - `TestUnknownNodeIgnored`.
  - `TestApprovalSurvivesRestart` (Review Focus 2): a new Binder and store on the same DB approve a pending incarnation.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement. Labels are written with a server-side apply under field manager `scav-server`.
- [ ] **Step 4:** Run `go test -race ./internal/server/k3s/` and expect PASS.
- [ ] **Step 5:** Commit `server: bootstrap tokens, approval and node labels`.

### Task 6: Retirement

**Files:** Create `internal/server/enrol/retire.go` and `retire_test.go`, add `POST /api/machines/{id}/retire` and the signed `POST /api/leave`.

**Interfaces:**
- Produces: `func (s *Store) Retire(ctx, incarnationID string) error`. It tombstones the incarnation in one transaction, then runs retry-safe steps, recording each one done: delete the Node, expire the tailnet node, delete any bootstrap token left. `POST /api/leave` is signed by the incarnation key and retires that incarnation.

- [ ] **Step 1: Write the failing tests:**
  - `TestRetireSteps`: each step runs once, and a crash after step 1 resumes at step 2 on the next call.
  - `TestRetiredReconnect` (Review Focus 4): a Node with the retired name shows up again and is deleted, with no label and the tailnet node still expired.
  - `TestLeaveNeedsSignature`: an unsigned or wrongly signed leave gets 401.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test -race ./internal/server/...` and expect PASS.
- [ ] **Step 5:** Commit `server: retirement and signed leave`.

### Task 7: Wire `scav-server serve`

**Files:** Modify `internal/server/app.go` and `internal/server/types/config.go`, add a `scav-server machine add --owner <email> --class <class>` command that prints a join token (for operators and tests).

**Interfaces:**
- Produces config keys: `tailnet.server_url`, `tailnet.listen_addr`, `tailnet.data_dir`, `tailnet.tls_cert`, `tailnet.tls_key`, `tailnet.stun_addr`, `k3s.binary`, `k3s.kubeconfig`, `k3s.api_upstream`. Startup order: database, Headscale, server tsnet node with `ServeAPI`, Binder, HTTP portal.

- [ ] **Step 1:** Write `TestServeStartsEverything` (a short-lived run on temp dirs with a fake k3s runner and a fake clientset): health OK, `machine add` prints a `scav_` token, and enrol with it returns a response carrying the server's tailnet IP.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement. Add one page to `web/`: Machines, listing the signed-in user's machines (all of them for an admin) with state and node name, an Add machine button that shows the join token once, and an Approve button in admin mode. Plain titles, no subtitle.
- [ ] **Step 4:** Run `go test -race ./...` and `npm run build` in `web/`, and expect PASS.
- [ ] **Step 5:** Commit `server: serve wires Headscale, the API node, the binder and the portal`.

### Task 8: `scav join` and `scav leave`

**Files:** Create `internal/agent/join/{join.go,leave.go,manifest.go,join_test.go}`, embed `deploy/k3s/*` in the binary, add `join` and `leave` to `internal/cli` and `cmd/scav`.

**Interfaces:**
- Produces: `scav join --server <https url>`. It reads the token from a prompt or stdin, generates the incarnation key into `/var/lib/scav/identity`, enrols, writes `/var/lib/scav/join.json`, and writes the containerd drop-in, base spec, island CNI config for the returned `PodCIDR` (bridge plus host-local in `/etc/cni/net.d`, and the `/opt/cni/bin` symlink to k3s's plugins, as in `spike/net/up.sh`) and k3s agent config (`server: https://198.18.0.1:6443`, `token`, `node-name`). It records every file and rule it creates in `/var/lib/scav/install.json`. `scav leave` sends the signed leave, then removes exactly what `install.json` lists, newest first.
- Preflight before changing anything: cgroup v2, k3s binary present at the pinned version, no other `scav` agent running, the server reachable.

- [ ] **Step 1: Write the failing tests** against a test enrol server and a temp root directory:
  - `TestJoinWritesManifest`: every written path is in `install.json`.
  - `TestLeaveRemovesOnlyManifest`: a pre-existing unrelated file in the same directories survives.
  - `TestJoinAgainAfterHalfJoin` (Review Focus 3): the server dies after enrol, `scav join` with a new token succeeds, and `leave` cleans both attempts.
  - `TestPreflightRefusesBeforeChanges`: with no k3s binary, nothing is written.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement. Output is plain: `joined as scav-m1-1, waiting for approval` and `left, the machine is back to how it was`.
- [ ] **Step 4:** Run `go test -race ./internal/agent/join/ ./internal/cli/` and expect PASS.
- [ ] **Step 5:** Commit `agent: scav join and scav leave`.

### Task 9: The agent runs tsnet, the DNAT rule and the k3s agent

**Files:** Create `internal/agent/tailnet/{forwarder.go,forwarder_test.go}` (from `spike/net/fwd`) and `internal/agent/daemon/k3s.go`, and modify `internal/agent/daemon/daemon.go`.

**Interfaces:**
- Produces: when `join.json` exists, `scav agent` starts a tsnet node with the saved state (the auth key is used only on first start), the forwarder on `127.0.0.1:16443` to `ServerTailnetIP:6443`, installs the DNAT rule and keeps it in place, and starts `k3s agent --config <path>` as a child, restarting it with backoff. Without `join.json`, the agent behaves exactly as today.
- The forwarder dials with 3 s per attempt and retries, as `spike/hsembed/FINDINGS.md` requires.

- [ ] **Step 1: Write the failing tests:**
  - `TestForwarderRetriesEarlyUp`: the first dial fails, a later one succeeds, and the connection is served.
  - `TestK3sSupervisorRestarts`: a fake child that exits is restarted with backoff, and stops on ctx done.
  - `TestNoJoinNoTailnet`: without `join.json` no tsnet node starts.
- [ ] **Step 2:** Run and expect failure.
- [ ] **Step 3:** Implement. The DNAT rule uses `iptables -t nat` and is re-checked every 30 s.
- [ ] **Step 4:** Run `go test -race ./internal/agent/...` and expect PASS.
- [ ] **Step 5:** Commit `agent: tsnet forwarder, DNAT and the supervised k3s agent`.

### Task 10: End-to-end integration test

**Files:** Create `test/integration/server_test.go` and extend `test/integration/harness.go`.

**Interfaces:**
- Consumes: both binaries, built with `CGO_ENABLED=0`.

- [ ] **Step 1: Write the tests.** The topology: a server container running k3s server with the Global Constraints flags plus `scav-server serve` with insecure TLS for tests, and an agent container on its own network that can reach only the server's HTTPS and STUN ports. The agent container also runs its own kernel tailscaled on a second Headscale, for Review Focus 5. The tests:
  - `TestJoinApproveRun`: `machine add`, `scav join`, the node registers unlabelled, approve, the labels appear, a team-a pod with a nodeSelector on the machine label runs there, and `kubectl logs` works.
  - `TestReplayRefused` (acceptance test 13): the used join token and the deleted bootstrap token are both refused.
  - `TestReclaimAfterJoin`: `scav reclaim` on the joined machine succeeds and the pod's container is gone.
  - `TestLeave`: `scav leave` deletes the Node, the tailnet node is expired, the machine's files are gone, and the donor's own tailnet still works.
  - `TestRetiredReconnect`: start the old agent state again after retirement; the Node is deleted again and no label appears.
  - `TestOwnTailscaleUntouched` (Review Focus 5): the donor's tailscale0 routes and peer reachability are the same before and after join and leave.
- [ ] **Step 2:** Run `SCAV_IT_IMAGES=<dir> go test -tags integration -timeout 40m ./test/integration/` and expect FAIL until the harness supports the topology.
- [ ] **Step 3:** Implement the harness additions.
- [ ] **Step 4:** Run the whole integration suite, old tests included, and expect PASS.
- [ ] **Step 5:** Commit `test: server and join end to end`.

### Task 11: Docs and cleanup

**Files:** Modify `README.md` and `AGENTS.md`. Delete `spike/hsembed/main.go`, `spike/juangocheck/` and `spike/net/fwd/` once Tasks 3 and 9 have absorbed them, keeping the findings files.

- [ ] **Step 1:** README: how to run `scav-server`, create the first admin, add a machine and join it. AGENTS.md: the server layout and the version pinning rule for Headscale and Tailscale.
- [ ] **Step 2:** Run `go build ./... && go vet ./... && go test -race ./...` and expect PASS.
- [ ] **Step 3:** Commit `docs: server and join`.

### Task 12: Continuous integration on GitHub Actions

**Files:**
- Create: `.github/workflows/ci.yml`, `.github/workflows/integration.yml`
- Modify: `test/integration/harness.go` (image source fallback), `test/integration/README.md`, `AGENTS.md` (one line on CI)

**Interfaces:**
- Produces: CI that runs on GitHub-hosted `ubuntu-24.04` runners, no secrets needed.
  - `ci.yml`, on push to any branch and on pull_request: Go 1.27.4 via actions/setup-go (go-version-file: go.mod), module cache; `go build ./...`, `go vet ./...`, `go vet -tags integration ./test/integration/`, `go test -race ./...`, `CGO_ENABLED=0 go build ./cmd/scav ./cmd/scav-server`; Node 22 via actions/setup-node with npm cache on web/package-lock.json; `npm ci && npm run build && npm test` in web/, then `git diff --exit-code web/dist/.gitkeep` style check that the placeholder survives. gofmt check (`test -z "$(gofmt -l . | grep -v '^web/node_modules/')"`).
  - `integration.yml`, on pull_request, nightly schedule (cron 03:17 UTC) and workflow_dispatch: one job per suite (agent: `-run 'Test(Exec|Unannounced|Reclaim|Start|Agent|Sidecar|Owner)'`, server: the server tests' names), each `go test -tags integration -v -timeout 60m ./test/integration/ -run ...`, with `concurrency` so a new push cancels the old run. On failure, upload the harness's container logs (`docker logs` of scav-it-* containers and the agent/server logs inside them) as an artifact.
- Harness: when `SCAV_IT_IMAGES` is unset, use the k3s image's default registry pulls instead of mounting an air-gap dir (runners have internet), and load busybox:1.37 from the registry. Keep the air-gap path working when the variable is set. Skip with a clear message only when Docker is missing.

- [ ] **Step 1:** Make the harness image source work both ways; run the agent integration suite locally with SCAV_IT_IMAGES set (air-gapped host) to prove nothing broke. The pull path can only be proven in Actions.
- [ ] **Step 2:** Write both workflows. Validate them with `actionlint` if available (`go run github.com/rhysd/actionlint/cmd/actionlint@latest`), else carefully by hand.
- [ ] **Step 3:** Document in test/integration/README.md and one line in AGENTS.md: unit CI on every push, integration on PRs and nightly, GPU acceptance tests not in CI.
- [ ] **Step 4:** Commit `ci: unit tests on push, integration suites on PRs and nightly`. Do not push; the controller reports and the user decides when to push.
