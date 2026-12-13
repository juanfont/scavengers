# Leftovers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close four gaps the reviews parked before v0.1.0: a stale base spec after a k3s pin bump, an unlimited public release download, a global hold the portal hides, and a tenant runtime the gate may not cover.

**Architecture:** CI regenerates the base spec from the pinned k3s and fails on a diff. The CLI release endpoint gets the existing per-address `rateLimiter` plus a cap on concurrent downloads. A new `GET /api/hold` feeds a banner on the Machines page. The server refuses a `k3s.runtime_handler` the drop-in doesn't gate, and the agent holds the machine while containerd reports `runc` or `nvidia` without the Scav base spec.

**Tech Stack:** Go 1.27.4, containerd CRI `Status` verbose info, React and Vite, GitHub Actions.

**Spec:** No separate design doc. The four items and their chosen fixes were agreed in conversation on 2026-12-13. The governing rules are the Invariants in `AGENTS.md`, chiefly fail closed.

## Global Constraints

- Fail closed. Anything the agent can't read about the runtime config keeps the machine held.
- Persist before effect. Holds go through `machine.SetHold`, which already persists first.
- Pinned stack is unchanged: k3s `v1.37.3+k3s1`, containerd `2.3.7`.
- CLI output stays terse, for example `scav update: the server is busy, try again in a minute`.
- Writing rules from `AGENTS.md` apply to comments, docs and commit messages. No em or en dashes.
- Commits are prefixed by area: `deploy:`, `server:`, `agent:`, `cli:`, `web:`, `docs:`, `ci:`.
- Integration suites stay at 7 agent, 7 controller, 9 server and 7 admission tests. No new integration test in this plan.

## Review Focus

1. A containerd that answers CRI `Status` without a `config` entry, or with JSON that doesn't parse. The agent must hold, never clear. Pinned by `TestRuntimeCheckUnreadable` in Task 4.
2. A node with `runc` gated but no `nvidia` handler at all, as in the integration harness. This must not hold, since the server restricts tenant pods to the configured handler. Pinned by `TestRuntimeCheckNoNvidia` in Task 4.
3. 20 users behind one NAT running `scav update` at once. Downloads 5 and up get a 503 the CLI explains, not a hang. Pinned by `TestCLIReleaseBusy` in Task 2 and `TestUpdateBusy` in Task 2.
4. The global hold can't be read because of a database error. The portal must not show "lending normally". Pinned by `TestGlobalHoldEndpointError` in Task 3 and the `shows an error` frontend test.
5. `scav leave` on a machine held for `runtime`. The hold must not survive into the next join. Pinned by `TestLeaveClearsRuntimeHold` in Task 4.

---

### Task 1: CI fails when the base spec drifts from the k3s pin

**Files:**
- Create: `deploy/k3s/check-base-spec.sh`
- Modify: `.github/workflows/ci.yml`, add job `base-spec`
- Modify: `AGENTS.md:52`, the line about regenerating the base spec

**Interfaces:**
- Produces: `deploy/k3s/check-base-spec.sh` with no arguments, exit 0 when `deploy/k3s/base-spec.json` matches, exit 1 with a `diff` otherwise.

- [ ] **Step 1: Write the script.** It reads the pin with `sed -n 's/.*K3sVersion = "\(.*\)"/\1/p' deploy/bundle/pins.go` and turns `+` into `-` for the image tag. It runs `deploy/k3s/gen-base-spec.sh "$tmp" docker run --rm --entrypoint ctr rancher/k3s:$tag`, then `diff <(jq -S . deploy/k3s/base-spec.json) <(jq -S . "$tmp")`. On a diff it prints `base-spec.json does not match k3s $version, run: deploy/k3s/gen-base-spec.sh deploy/k3s/base-spec.json docker run --rm --entrypoint ctr rancher/k3s:$tag` and exits 1. Use `set -euo pipefail` and an `EXIT` trap that removes the temp file.

- [ ] **Step 2: Check it passes on the current tree.**
Run: `deploy/k3s/check-base-spec.sh && echo ok`
Expected: `ok`. On 2026-12-13 the checked-in spec matched v1.37.3+k3s1.

- [ ] **Step 3: Check it fails on drift.**
Run: `cp deploy/k3s/base-spec.json /tmp/bs && jq '.process.cwd="/x"' /tmp/bs > deploy/k3s/base-spec.json; deploy/k3s/check-base-spec.sh; echo rc=$?; cp /tmp/bs deploy/k3s/base-spec.json`
Expected: the diff, the regenerate hint, and `rc=1`.

- [ ] **Step 4: Add the CI job.** In `.github/workflows/ci.yml`, add job `base-spec` on `ubuntu-24.04`. It uses the same pinned `actions/checkout` as the `go` job, then `run: deploy/k3s/check-base-spec.sh`. Docker and jq are on the runner image.

- [ ] **Step 5: Update AGENTS.md.** Replace the sentence "Regenerate `deploy/k3s/base-spec.json` with `deploy/k3s/gen-base-spec.sh` whenever the k3s pin moves." with "Regenerate `deploy/k3s/base-spec.json` whenever the k3s pin moves. CI runs `deploy/k3s/check-base-spec.sh` on every push, and it prints the command."

- [ ] **Step 6: Commit**
```bash
git add deploy/k3s/check-base-spec.sh .github/workflows/ci.yml AGENTS.md
git commit -m "ci: fail when the base spec drifts from the k3s pin"
```

### Task 2: Rate limit the public scav download

**Files:**
- Modify: `internal/server/api/cliconfig.go`, `CLIReleaseHandler`
- Modify: `internal/server/api/app.go`, the `App` fields and `NewApp`
- Modify: `internal/cli/update.go:212`, the status check in the fetch
- Test: `internal/server/api/cliconfig_test.go`, `internal/cli/update_test.go`

**Interfaces:**
- Produces: constants in `cliconfig.go`: `releaseRateLimit = 30` requests per hour per `rateKey`, `releaseRateKeys = 100000`, `releaseConcurrent = 4` concurrent binary downloads. App fields `releaseLimiter *rateLimiter` and `releaseSlots chan struct{}`, the latter with capacity `releaseConcurrent`.

- [ ] **Step 1: Write the failing server tests** in `cliconfig_test.go`, using `newTestEnv` and `e.do` from `machines_test.go`, with `SetRelease` set to a small fake release.
  - `TestCLIReleaseRateLimit`: 30 GETs of `joinproto.CLIReleasePath` from remote `"192.0.2.7:1234"` return 200. The 31st returns 429 with body `too many requests\n`. A GET from `"192.0.2.8:1234"` still returns 200. The `.sig` path draws on the same budget.
  - `TestCLIReleaseBusy`: fill `e.app.releaseSlots` to capacity from the test, then GET the binary. Expect 503, header `Retry-After: 30`, body `busy, try again shortly\n`. A GET of the `.sig` path still returns 200, since only the binary takes a slot.

- [ ] **Step 2: Run them to see them fail.**
Run: `go test ./internal/server/api/ -run 'TestCLIRelease(RateLimit|Busy)' -v`
Expected: FAIL, 200 where 429 or 503 was expected.

- [ ] **Step 3: Implement.** `CLIReleaseHandler` checks `a.releaseLimiter.allow(rateKey(clientip.FromRequest(r)))` first. For the binary, but not the `.sig`, it takes a slot with a non-blocking send on `a.releaseSlots` and releases it after the write. When no slot is free it answers 503 with `Retry-After: 30`. The 404 for "this server carries no scav" stays ahead of both checks.

- [ ] **Step 4: Write the failing CLI test** `TestUpdateBusy` in `internal/cli/update_test.go`, against an `httptest.Server` that answers the binary path with 503, and in a second case with 429. Expect exit code 1 and stderr exactly `scav update: the server is busy, try again in a minute\n` in both cases.

- [ ] **Step 5: Implement.** In the fetch in `update.go`, map `429` and `503` to an error whose message is `the server is busy, try again in a minute`. Other non-200 answers keep today's message.

- [ ] **Step 6: Run the tests.**
Run: `go test -race ./internal/server/api/ ./internal/cli/`
Expected: PASS.

- [ ] **Step 7: Commit**
```bash
git add internal/server/api internal/cli/update.go internal/cli/update_test.go
git commit -m "server: rate limit the public scav download"
```

### Task 3: The portal shows the global hold

**Files:**
- Create: `internal/server/api/globalhold.go`, `internal/server/api/globalhold_test.go`
- Modify: `internal/server/api/app.go`, the route next to `/api/machines`
- Modify: `web/src/lib/api.ts`, `web/src/pages/Machines.tsx`
- Create: `web/src/components/GlobalHold.tsx`, `web/src/components/GlobalHold.test.tsx`
- Modify: `docs/operating.md`, the section on `hold --all`, with one sentence saying the portal shows it

**Interfaces:**
- Produces: `GET /api/hold`, which needs any signed-in user through `RequireAuth`, answers `{"hold": true|false}` with 200, and answers 500 with `could not read the global hold` when `enrol.Store.GlobalHold` errors. Frontend `api.getGlobalHold(): Promise<{ hold: boolean }>` and component `<GlobalHold />`.

- [ ] **Step 1: Write the failing Go tests** in `globalhold_test.go`.
  - `TestGlobalHoldEndpoint`: signed-in non-admin, hold off gives `{"hold":false}`. After `e.store.SetGlobalHold(ctx, true)` it gives `{"hold":true}`. Without a cookie it gives 401.
  - `TestGlobalHoldEndpointError`: close the enrol store's database, then expect 500.

- [ ] **Step 2: Run them to see them fail.**
Run: `go test ./internal/server/api/ -run TestGlobalHold -v`
Expected: FAIL with 404.

- [ ] **Step 3: Implement `func (a *App) GlobalHoldHandler(w http.ResponseWriter, r *http.Request)`** in `globalhold.go` and register it in `app.go` with `.Methods("GET")`.

- [ ] **Step 4: Write the failing frontend tests** in `GlobalHold.test.tsx`, mocking `getApiClient` the way `MachineActions.test.tsx` does.
  - `hold on`: renders `Lending is paused on every machine. An admin ran scav-server hold --all.`
  - `hold off`: renders nothing.
  - `shows an error`: when `getGlobalHold` rejects, renders `Could not read the global hold.`

- [ ] **Step 5: Implement.** Add `getGlobalHold` to `api.ts`. `GlobalHold.tsx` fetches on mount and every 30 s, and renders an `Alert` with the copy above. `Machines.tsx` renders `<GlobalHold />` above the table.

- [ ] **Step 6: Run the tests.**
Run: `go test -race ./internal/server/api/ && cd web && npm test && npm run build && test -f dist/.gitkeep`
Expected: PASS, and `dist/.gitkeep` survives.

- [ ] **Step 7: Commit**
```bash
git add internal/server/api web/src docs/operating.md
git commit -m "web: show the global hold on the machines page"
```

### Task 4: Only gated runtimes run tenant pods

**Files:**
- Modify: `internal/server/types/config.go:453`, the validation
- Modify: `internal/agent/state/state.go`, add the reason
- Create: `internal/agent/daemon/runtimecheck.go`, `internal/agent/daemon/runtimecheck_test.go`
- Modify: `internal/agent/daemon/daemon.go`, start the check next to the pod firewall loop for a joined machine
- Modify: `internal/agent/join/leave.go:142-152`, clear the new hold
- Modify: `docs/operating.md`, the `k3s.runtime_handler` line
- Test: `internal/server/types/config_test.go`, `internal/agent/join/join_test.go`

**Interfaces:**
- Produces:
  - `state.Runtime Reason = "runtime"`.
  - `func gatedRuntimes(info map[string]string, baseSpec string) error` in `runtimecheck.go`. It is pure, takes `StatusResponse.Info` from CRI `Status` with `Verbose: true`, and returns nil only when the rules below hold.
  - `func (d *daemon) startRuntimeCheck() func()`, built like `startPodFW`: check once, then every `DNATInterval`, set `state.Runtime` on failure, clear only `state.Runtime` on success, log each change once.
- Facts checked on k3s v1.37.3+k3s1 on 2026-12-13: `Info["config"]` is a JSON string, and the runtimes sit at `.containerd.runtimes.<name>.baseRuntimeSpec`. A bare k3s lists `runc` and `runhcs-wcow-process`, the latter with an empty spec.

The rules for `gatedRuntimes`:
1. `Info["config"]` is missing or doesn't parse: error `containerd config unreadable`.
2. `runc` is missing, or its `baseRuntimeSpec` isn't `baseSpec`: error `runtime runc runs without the Scav hook`.
3. `nvidia` is present and its `baseRuntimeSpec` isn't `baseSpec`: error `runtime nvidia runs without the Scav hook`.
4. Any other handler is ignored, because admission pins tenant pods to `runtimeClassName: scav`, whose handler step 5 limits to `runc` or `nvidia`.

- [ ] **Step 1: Write the failing server config test** `TestRuntimeHandlerMustBeGated` in `config_test.go`. `runc` and `nvidia` load. `crun` fails with `k3s.runtime_handler must be runc or nvidia, the runtimes the Scav hook covers`.

- [ ] **Step 2: Write the failing agent tests** in `runtimecheck_test.go`, as a table over `gatedRuntimes` with `baseSpec = "/etc/scav/base-spec.json"`.
  - `TestRuntimeCheckGated`: runc and nvidia both carry the spec, plus `runhcs-wcow-process` with `""`. Expect nil.
  - `TestRuntimeCheckNoNvidia`: only runc, carrying the spec. Expect nil.
  - `TestRuntimeCheckUngated`: runc carries `""`. Expect the runc error. Then nvidia carries `/other.json`. Expect the nvidia error.
  - `TestRuntimeCheckUnreadable`: no `config` key, then `config` set to `{`. Expect `containerd config unreadable` both times.

- [ ] **Step 3: Write the failing leave test** `TestLeaveClearsRuntimeHold` in `join_test.go`, next to the test that covers the `podns` hold: a state file holding `runtime` has no `runtime` hold after `scav leave`.

- [ ] **Step 4: Run them to see them fail.**
Run: `go test ./internal/server/types/ ./internal/agent/daemon/ ./internal/agent/join/ -run 'RuntimeHandler|RuntimeCheck|RuntimeHold' -v`
Expected: FAIL, undefined `gatedRuntimes` and `state.Runtime`.

- [ ] **Step 5: Implement.**
  - The config check.
  - `state.Runtime`.
  - `gatedRuntimes`.
  - `startRuntimeCheck`. It reads `Status` through the CRI connection the daemon already opens for `runtime.CRI`, adding `func (c *CRI) Info(ctx context.Context) (map[string]string, error)` to `internal/agent/runtime/runtime.go` with a 5 s timeout. A CRI error counts as unreadable and holds.
  - Before containerd first answers, the machine is held for `runtime`, so a fresh join stays shut until the first good check.
  - The leave cleanup.

- [ ] **Step 6: Run unit tests, vet and the agent suite.**
Run: `go build ./... && go vet ./... && go test -race ./... && go test -tags integration -timeout 60m ./test/integration/ -run "$(grep AGENT_TESTS: .github/workflows/integration.yml | cut -d' ' -f4)"`
Expected: PASS, with 7 agent tests. The harness uses `runtime_handler: runc` and has no `nvidia` handler, so this also proves rule 4 doesn't hold its machines.

- [ ] **Step 7: Update `docs/operating.md`.** It should say `k3s.runtime_handler` accepts `runc` or `nvidia`, and that an agent whose containerd runs either without the Scav base spec holds the machine with reason `runtime`.

- [ ] **Step 8: Commit**
```bash
git add internal/server/types internal/agent docs/operating.md
git commit -m "agent: hold while a tenant runtime runs without the hook"
```
