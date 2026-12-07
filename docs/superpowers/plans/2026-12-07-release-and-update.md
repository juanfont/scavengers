# Release, Single Binaries and Self-Update Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One file to install on each side, k3s inside it, signed releases, agents and CLIs that update themselves, and the fixes the first hardware run asked for.

**Architecture:** Release builds embed the pinned k3s binary in `scav` and `scav-server`, and a small `scav-hook` binary in `scav`. Both extract what they carry to versioned directories and check its hash. `scav-server` runs k3s itself, with the host setup README.md describes today, and applies Kueue and NVIDIA's device plugin. `scav-server` also carries the `scav` of its own version, so a server upgrade brings the agents' next version with it. An admin starts the rollout. Agents download over the tailnet, check an ML-DSA-87 signature, replace themselves and let systemd restart them. Users run `scav update`.

**Tech Stack:** Go 1.27.4, k3s v1.37.3+k3s1, Kueue v0.21.0, NVIDIA k8s-device-plugin v0.20.2, `crypto/mldsa` (ML-DSA-87), `github.com/creativeprojects/go-selfupdate/update` for the binary swap (see Task 11), GitHub Actions.

**Spec:** The design doc, Project Scavengers (Claude Doc), sections Trust model, Network, Reclaim and Later releases. The hardware findings in `test/hardware/FINDINGS.md`. User decisions on 7 December 2026: k3s embedded as a binary in both `scav` and `scav-server`; clients update themselves; use a library for self-update where a sound one exists; ship NVIDIA's device plugin, applied by the server.

## Global Constraints

- Pins: k3s `v1.37.3+k3s1`, Kueue `v0.21.0`, NVIDIA k8s-device-plugin `v0.20.2` (`nvcr.io/nvidia/k8s-device-plugin:v0.20.2`). Headscale, `tailscale.com`, wireguard-go and gvisor stay exactly as `go.mod` has them. A new dependency that moves any of those four is refused.
- One build tag, `release`, turns on every embed. Without it the binaries build and test as today, with nothing embedded, and need `--k3s` or `k3s.binary` set as now. `go test ./...` must never need the embedded files.
- Embedded files live outside git. `just fetch` downloads them into `deploy/bundle/` (git-ignored) and checks each against the SHA-256 written in `deploy/bundle/pins.go`.
- Extracted files: agent side under `/var/lib/scav/bin/<version>/`, server side under `<data_dir>/bin/<version>/`, mode 0755, owned by root, written to a temp name, fsynced, renamed. The hash is checked after every extract and at every start. A mismatch is an error, never a re-download.
- The hook binary is `scav-hook`. The base spec runs it at `/var/lib/scav/bin/<version>/scav-hook`, written by join and rewritten by an update before the old version's directory is removed.
- Version: `internal/version.Version`, set with `-ldflags "-X github.com/juanfont/scavengers/internal/version.Version=v0.1.0"`. Unset, it is `dev` plus the VCS revision as today's `buildVersion` does. The agent report, `scav version`, `scav-server version`, `/api/cli/config` and every update decision use it.
- Signing: ML-DSA-87 from `crypto/mldsa`, with context `scav-release-v1`. No ed25519 or other 256-bit curve anywhere in release signing. The public key is `deploy/release/release.pub`, the 2592-byte encoding, base64, embedded in every build. A signature is the raw 4627-byte ML-DSA-87 signature over the file's bytes, base64, in `<file>.sig`. The private key is the 32-byte seed, base64, never in the repo; CI reads it from the secret `SCAV_RELEASE_KEY` and rebuilds the key with `mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)`.
- Agent exit code 75 means "updated, start me again". The unit join installs restarts on it.
- Unit file join installs at `/etc/systemd/system/scav-agent.service`: `KillMode=process`, `Restart=on-failure`, `RestartForceExitStatus=75`, `RestartSec=1`, `ExecStart=/opt/scav/bin/scav agent`, `WantedBy=multi-user.target`. Leave removes it.
- No ed25519, X25519 or P-256 key that Scavengers itself generates. Release signing is ML-DSA-87, agent request signing ML-DSA-65, k3s keys P-384. The tailnet's Curve25519 belongs to Tailscale and is out of scope.
- Writing rules from AGENTS.md apply to all prose, comments, commit messages and CLI output.

## Review Focus

1. A gate hook that is missing or the wrong version after an update must fail closed: the base spec points at a path that exists before k3s starts any container. Task 11 tests a start during an update.
2. A partial download or a bad signature must leave the old binary in place and running. Task 11 and Task 13 test both.
3. An update must not happen while a reclaim is in flight, and the agent's restart must not open the gate. Task 11 tests the gate state across the restart.
4. A server host without root, `nft` or the dummy interface module must fail at start with a message naming what is missing, not half set up. Task 8 tests each missing piece.
5. Extracted files tampered with on disk are caught at the next start. Task 3 tests a flipped byte.

---

### Task 1: Version

**Files:**
- Create: `internal/version/version.go`, `internal/version/version_test.go`
- Modify: `internal/agent/daemon/report.go` (drop `buildVersion`), `cmd/scav/main.go`, `cmd/scav-server/cli/root.go` (or where commands are registered)

**Interfaces:**
- Produces: `var Version string`, `func String() string` (Version if set, else `dev-<vcs revision>` or `dev`), `func Compare(a, b string) int` for `vMAJOR.MINOR.PATCH` with `dev*` lowest.

- [ ] **Step 1: Write the failing tests** `TestStringDefaultsToDev`, `TestCompare` with cases `v0.1.0<v0.1.1`, `v0.2.0>v0.1.9`, `dev<v0.0.1`, equal.
- [ ] **Step 2: Run** `go test ./internal/version/` and see them fail.
- [ ] **Step 3: Implement**, and add `scav version` and `scav-server version`, each printing `String()`. The agent report uses `version.String()`.
- [ ] **Step 4: Run** `go test ./internal/version/ ./internal/agent/daemon/` and see them pass.
- [ ] **Step 5: Commit** `version: one version for every binary`.

### Task 1b: Install keys on ML-DSA-65

**Files:**
- Modify: `internal/joinproto/sign.go` and its tests, `internal/agent/join/join.go` (`LoadIdentity`, key generation at join), `internal/server/enrol/store.go` (key length check), `internal/agent/daemon/report.go`, `internal/server/agentapi/agentapi.go`, `internal/server/api/retire.go`, `internal/server/api/machines.go`, and any other caller `grep -rn crypto/ed25519 internal cmd` finds

**Interfaces:**
- Consumes: nothing new.
- Produces: `joinproto.Sign(priv *mldsa.PrivateKey, method, path string, body []byte, now time.Time) http.Header` and `joinproto.Verify(pub *mldsa.PublicKey, h http.Header, method, path string, body []byte, now time.Time) error`, with ML-DSA-65 and context `scav-request-v1`. The identity file holds the 32-byte seed, rebuilt with `mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)`. Enrolment stores the 1952-byte public key. A 32-byte key from an older install is refused with `install key is not ML-DSA-65, run scav leave and join again`. Nothing is released, so there is no migration. After this task `grep -rn crypto/ed25519 internal cmd` finds nothing.

- [ ] **Step 1: Write the failing tests.** In `internal/joinproto`: round trip; a signature made with another context fails; a body, path or method changed by one byte fails; a 32-byte public key is refused. In `internal/server/enrol`: `TestEnrolRefusesEd25519Key`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test -race ./...` and the server and controller integration suites.
- [ ] **Step 5: Commit** `joinproto: sign agent requests with ML-DSA-65`.

### Task 2: Embedded files and their pins

**Files:**
- Create: `deploy/bundle/pins.go` (no build tag), `deploy/bundle/embed_release.go` (`//go:build release`), `deploy/bundle/embed_dev.go` (`//go:build !release`), `deploy/bundle/fetch.sh`, `deploy/bundle/.gitignore`
- Modify: `justfile` (`fetch`, `release` recipes), `.gitignore`

**Interfaces:**
- Produces in package `bundle` (import path `github.com/juanfont/scavengers/deploy/bundle`):
  - `type File struct { Name, Version, SHA256 string; Data []byte }`
  - `func K3s() (File, bool)` and `func Hook() (File, bool)` and `func Scav() (File, bool)`; the bool is false in dev builds.
  - `const K3sVersion = "v1.37.3+k3s1"`, `K3sSHA256 = "<from the release's sha256sum-amd64.txt>"`.

- [ ] **Step 1: Write the failing test** `TestDevBuildHasNothing` (no tag: all three return false) and, under `//go:build release`, `TestReleaseBuildHashes` (each file's SHA-256 equals its pin).
- [ ] **Step 2: Run** `go test ./deploy/bundle/` and see it fail.
- [ ] **Step 3: Implement.** `fetch.sh` downloads k3s for amd64 and checks the pin. `scav-hook` and `scav` are not fetched; `just release` builds `scav-hook` first, then `scav` with `-tags release`, then copies `scav` into `deploy/bundle/` and builds `scav-server` with `-tags release`. Their pins are the hashes of what was just built, written to `deploy/bundle/built.go` (git-ignored) by the recipe. Only amd64 for now.
- [ ] **Step 4: Run** `go test ./deploy/bundle/` and `just release` once, then `go test -tags release ./deploy/bundle/`, and see both pass.
- [ ] **Step 5: Commit** `deploy: embed k3s, the hook and scav in release builds`.

### Task 3: Extract with a hash check

**Files:**
- Create: `internal/extract/extract.go`, `internal/extract/extract_test.go`

**Interfaces:**
- Consumes: `bundle.File`.
- Produces: `func Install(dir string, f bundle.File) (path string, err error)`: writes `dir/<f.Version>/<f.Name>` if absent, checks its SHA-256 every call, returns the path. `func Prune(dir, keep string) error` removes every version directory but `keep`.

- [ ] **Step 1: Write the failing tests** `TestInstallWritesOnce`, `TestInstallCatchesTamper` (flip one byte on disk, the next `Install` returns an error naming the file and does not rewrite it), `TestInstallIsAtomic` (a leftover temp file from a crash is ignored and removed), `TestPruneKeepsOne`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement** with a temp file in the same directory, fsync, rename, directory fsync.
- [ ] **Step 4: Run** `go test ./internal/extract/` and see them pass.
- [ ] **Step 5: Commit** `extract: install embedded binaries with a hash check`.

### Task 4: scav-hook

**Files:**
- Create: `cmd/scav-hook/main.go`
- Modify: `cmd/scav/main.go` (keep `scav hook` for dev builds), `internal/agent/join/join.go` (`DefaultHookPath` goes away; the hook path comes from the extract), `deploy/k3s/gen-base-spec.sh` comment

**Interfaces:**
- Consumes: `hook.Decide` as `scav hook` calls it today.
- Produces: a binary that does exactly what `scav hook` does, with the same exit codes and log lines. `go list -deps ./cmd/scav-hook` has no `tailscale.com`, `k8s.io` or NVML package.

- [ ] **Step 1: Write the failing test** `TestHookBinaryIsSmall` in `cmd/scav-hook`: runs `go list -deps` and fails on any of those import paths.
- [ ] **Step 2: Run** and see it fail (no package yet).
- [ ] **Step 3: Implement** `main` calling the hook package.
- [ ] **Step 4: Run** the test and the agent integration suite, `TestStartHeldAfterHook` and `TestAgentRestartAndReboot` with the harness pointed at `scav-hook`, and see them pass.
- [ ] **Step 5: Commit** `hook: a small scav-hook binary`.

### Task 5: The agent runs what it carries

**Files:**
- Modify: `internal/agent/join/join.go`, `internal/agent/join/leave.go`, `internal/agent/daemon/daemon.go`, `internal/agent/daemon/k3s.go`, `internal/cli/join.go`, `cmd/scav/main.go`
- Test: `internal/agent/join/join_test.go`, `internal/agent/daemon/daemon_test.go`

**Interfaces:**
- Consumes: `extract.Install`, `bundle.K3s`, `bundle.Hook`.
- Produces: join extracts both into `/var/lib/scav/bin/<version>/`, writes the base spec with that hook path, copies its own executable to `/opt/scav/bin/scav` if it runs from elsewhere, and installs the unit from Global Constraints. The agent extracts again at start (a no-op when present), runs k3s from there, and refuses to start when the hook path in the base spec does not exist. `--k3s` and `--hook` stay for dev builds and the integration harness. Leave removes the unit, `/var/lib/scav/bin` and `/opt/scav/bin/scav`.

- [ ] **Step 1: Write the failing tests** `TestJoinExtractsAndPointsSpecAtHook`, `TestJoinInstallsUnit` (exact unit text), `TestAgentRefusesMissingHook`, `TestLeaveRemovesBinariesAndUnit`, all against a temp root as the join tests do now. Dev builds without embeds use a fake `bundle.File` injected through `join.Options`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/agent/... ./internal/cli/` and the server integration suite, and see them pass.
- [ ] **Step 5: Commit** `agent: run the k3s and hook that scav carries`.

### Task 6: Kubelet limits and the owner reservation

**Files:**
- Modify: `internal/server/types/config.go`, `internal/joinproto/proto.go` (`EnrolResponse`), `internal/server/enrol/*.go` (fill it), `internal/agent/join/join.go` (`k3sConfig`), `config.example.yml`, `README.md`

**Interfaces:**
- Produces: config `node: {pod_max_pids: 4096, reserve: {cpu: "2", memory: 4Gi}}` with those defaults. `EnrolResponse.PodMaxPIDs int`, `EnrolResponse.Reserve {CPU, Memory string}`. `k3s-agent.yaml` gains `kubelet-arg: ["pod-max-pids=4096", "system-reserved=cpu=2,memory=4Gi"]`.

- [ ] **Step 1: Write the failing tests** `TestK3sConfigHasLimits` (exact lines), `TestConfigNodeDefaults`, and in the server integration suite `TestNodeReservesForOwner`: the joined node's allocatable CPU is capacity minus 2.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.** The quota code needs no change: it already reads allocatable.
- [ ] **Step 4: Run** unit tests and `TestNodeReservesForOwner`, and see them pass.
- [ ] **Step 5: Commit** `agent: limit pod pids and reserve for the owner`.

### Task 7: Refused starts are marked, and a clearer reclaim error

**Files:**
- Modify: `internal/agent/hook/hook.go` (read `io.kubernetes.cri.sandbox-uid`), `internal/agent/api/api.go` (`Request` gains `PodUID`), `internal/agent/daemon/*.go` (a refused start of a borrowed pod goes on the report's `Reclaimed` list), `internal/cli/cli.go` (reclaim and exec)
- Test: `internal/agent/hook/hook_test.go`, `internal/agent/daemon/daemon_test.go`, `internal/cli/cli_test.go`, `test/integration/agent_test.go`

**Interfaces:**
- Produces: a refused start adds `PodRef{Namespace, Name, UID}` to the next report, once per pod. The CLI prints `reclaim failed: the agent stopped, the machine stays held` when the owner socket closes mid-request, and exits 1.

- [ ] **Step 1: Write the failing tests** `TestHookSendsPodUID`, `TestRefusedStartIsReported`, `TestReclaimSaysAgentStopped`, and extend `TestStartHeldAfterHook` to check the refused pod carries `scav.dev/Reclaimed` (server suite) or is on the report (agent suite).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `agent: report refused starts as reclaimed`.

### Task 8: scav-server runs k3s

**Files:**
- Create: `internal/server/k3shost/host.go` (host setup), `internal/server/k3shost/run.go` (supervise), tests beside them
- Modify: `internal/server/types/config.go` (`k3s.managed bool`, default true in release builds; `k3s.server_pod_cidr` default `10.39.255.0/24`), `internal/server/app.go`, `README.md` (Running the server becomes: run `scav-server serve` as root), `config.example.yml`

**Interfaces:**
- Consumes: `extract.Install`, `bundle.K3s`, `authz.K3sFiles`.
- Produces: with `k3s.managed`, `serve` checks root, `nft` and the dummy link type first and stops with `k3s host: <what> missing` if not; then creates `scav-vip` with `198.18.0.1/32`, loads the `scav-apiserver` nftables table from README.md, writes the island CNI config on `server_pod_cidr`, writes the authorization files, extracts k3s, starts `k3s server` with the flags in `config.example.yml` and the authorization flag, waits up to 3 minutes for its node Ready, and stops k3s with SIGTERM and a 30 s grace on shutdown. Each step is idempotent. Unmanaged keeps today's behaviour.

- [ ] **Step 1: Write the failing tests** `TestHostSetupIsIdempotent` and `TestHostSetupNamesWhatIsMissing` against a fake command runner, `TestK3sServerArgs` (exact flags).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the unit tests, then switch the integration harness's server container to managed mode (its `srvInit` shrinks to the cgroup lines) and run all four suites.
- [ ] **Step 5: Commit** `server: run k3s and set up its host`.

### Task 8b: k3s on P-384 keys

Read `spike/certs/FINDINGS.md` first. `spike/certs/reissue.go` is the spike's re-issue logic.

**Files:**
- Create: `internal/k3spki/pki.go` (seed keys, re-issue leaves), `internal/k3spki/pki_test.go`
- Modify: `internal/server/k3shost/run.go`, `internal/agent/join/join.go`, the integration harness

**Interfaces:**
- Consumes: Task 8's supervised `k3s server`.
- Produces:
  - `func SeedServer(dataDir string) error` writes P-384 keys at every CA key path, `service.key` and `service.current.key` under `<dataDir>/server/tls`, and at every `agent/*.key`, only where no file exists.
  - `func SeedAgent(dataDir string) error` does the agent half. `scav join` calls it before the agent first starts k3s.
  - `func Reissue(dataDir string, minLeft time.Duration) (int, error)` re-issues every non-CA certificate under `server/tls`, and the one in `server/tls/dynamic-cert.json`, with a new P-384 key, the same subject, SANs and usages, and one year of validity, when its key is not P-384 or it has less than `minLeft` left. It returns how many it re-issued.
  - Server start order: `SeedServer`, start k3s, wait Ready, `Reissue(dataDir, 150*24*time.Hour)`. If it re-issued any, write the new `dynamic-cert.json` into the `kube-system/k3s-serving` secret and restart k3s once. At every later start, `Reissue` runs before k3s starts.
  - Nothing ever runs `k3s certificate rotate`.

- [ ] **Step 1: Write the failing tests.** `TestSeedLeavesExistingKeys`, `TestReissueKeepsSubjectAndSANs`, `TestReissueSkipsP384WithTimeLeft`, `TestReissueRenewsUnder150Days`, `TestReissueSignsWithTheRightCA` (the `.nochain` copies of a CA have no key and must not be picked).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Add the integration check** `TestNoP256Keys` to the server suite: after join, every certificate under the server's and the agent's k3s data dir is P-384, and the live certificates on 6443 and both 10250 ports are P-384. Restart the server and check again. Run all four suites. The server suite's expected count goes from 7 to 8 in CI and AGENTS.md.
- [ ] **Step 5: Commit** `server: run k3s on P-384 keys`.

### Task 9: The server applies Kueue and the device plugin

**Files:**
- Create: `deploy/nvidia/device-plugin-v0.20.2.yaml` (the run's DaemonSet: `runtimeClassName: nvidia`, tolerations for `scav.dev/pending`, `scav.dev/held` and `nvidia.com/gpu`, node affinity away from the control plane), `deploy/manifests.go` (embeds it and `deploy/kueue/kueue-v0.21.0.yaml` with no build tag; they are small)
- Modify: `internal/server/app.go` or `internal/server/controller/` (apply at start, server-side apply, field manager `scav-server`), `README.md` (drop the manual Kueue step)

**Interfaces:**
- Produces: on start, with `k3s.managed`, the server applies both manifests, keeps Kueue on the server node as the harness does, and waits for the Kueue webhook as `installKueue` does.

- [ ] **Step 1: Write the failing tests** `TestDevicePluginManifest` (parses, image pin, the three tolerations, runtime class) and an integration check that `kube-system/nvidia-device-plugin-daemonset` exists after start.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement**, and delete `installKueue` from the harness.
- [ ] **Step 4: Run** the four suites and see them pass.
- [ ] **Step 5: Commit** `server: apply Kueue and NVIDIA's device plugin`.

### Task 10: Private CA for the server's own tailnet node

**Files:**
- Modify: `internal/server/types/config.go` (`tailnet.ca_file`), `cmd/scav-server/cli/serve.go` (before anything opens TLS, set `SSL_CERT_FILE` to a file holding the system roots plus `ca_file`), `config.example.yml`, `test/hardware/up.sh` (drop the env)

- [ ] **Step 1: Write the failing test** `TestServeTrustsTailnetCA`: with `ca_file` set, the process environment's `SSL_CERT_FILE` names a file containing that CA and the system roots.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see it pass.
- [ ] **Step 5: Commit** `server: trust a private CA for its own tailnet node`.

### Task 11: Agent self-update

**Files:**
- Create: `internal/update/update.go` (verify and apply), `internal/update/update_test.go`, `deploy/release/release.pub`
- Modify: `internal/joinproto/report.go` (`ReportAnswer.Update *AgentUpdate`, `AgentUpdate{Version, SHA256 string}`, `ReleasePath = "/v1/release/scav"`), `internal/server/agentapi/*.go` (serve `bundle.Scav()` and its `.sig` at `ReleasePath`, signed request as the report), `internal/server/enrol/*.go` and a migration (desired version per machine), `cmd/scav-server/cli/machine.go` (`machine update <id>|--all`), portal Machines page (Update and Update all), `internal/agent/daemon/*.go`

**Interfaces:**
- Produces:
  - `func Verify(pub *mldsa.PublicKey, data, sig []byte) error`, using `mldsa.Verify` with `&mldsa.Options{Context: "scav-release-v1"}`. Tests: a signature made with another context fails, a signature from another key fails, one flipped byte in data fails, a truncated signature fails.
  - `func Apply(exe string, data []byte) error`: replaces `exe` atomically and keeps the previous file as `exe.old` until the next start succeeds.
  - Dependency check first: `go get github.com/creativeprojects/go-selfupdate/update@latest`, then `git diff go.mod`. If any of the four pinned modules moved, drop it and implement `Apply` with a temp file, fsync, rename and `.old` in this package. Record which in the commit message.
  - The agent, when the answer carries an `Update` newer than `version.String()` and no reclaim is in flight: downloads, checks SHA-256 and signature, `Apply`s `/opt/scav/bin/scav`, extracts the new version's k3s and hook, rewrites the base spec to the new hook path, then exits 75. The next start prunes the old version directory once k3s is running. Any failure logs `update failed: <reason>`, keeps the running version and retries after 10 minutes.

- [ ] **Step 1: Write the failing tests** `TestVerifyRejectsBadSignature`, `TestApplyKeepsOldOnFailure`, `TestAgentSkipsUpdateDuringReclaim`, `TestAgentUpdateRewritesSpecBeforeExit`, and in the server integration suite `TestAgentUpdates`: the harness builds a second `scav` with `-X version.Version=v0.0.2`, the server carries it, `machine update` on the joined machine, the agent comes back reporting `v0.0.2`, the gate was never open while it restarted (hook refusals only), and a borrower started during the update was refused or ran under the new hook, never without one.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** unit tests and the server suite and see them pass.
- [ ] **Step 5: Commit** `agent: update itself from the server`.

### Task 12: scav update for users

**Files:**
- Modify: `internal/joinproto/cli.go` (`CLIConfig.Version string`), `internal/server/api/cliconfig.go`, `internal/server/api/` (public `GET /api/cli/release/scav` and `.sig`), `internal/cli/` (`scav update`; `login` and `run` print `scav <v> is older than the server's <v>, run scav update` once per command when behind), `cmd/scav/main.go`

- [ ] **Step 1: Write the failing tests** `TestUpdateReplacesBinary` (httptest server, signed blob, temp exe), `TestUpdateRefusesBadSignature`, `TestRunWarnsWhenBehind`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement** with `update.Verify` and `update.Apply`. `scav update` needs write access to its own file and says `cannot replace <path>: <err>` otherwise.
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `cli: scav update`.

### Task 13: Release workflow

**Files:**
- Create: `.github/workflows/release.yml`, `deploy/release/sign.go` (`go run ./deploy/release/sign.go <file>` reads the key from `SCAV_RELEASE_KEY`, writes `<file>.sig`)
- Modify: `justfile`, `README.md` (Building, and Releasing: how to make the key, where the secret goes)

**Interfaces:**
- Produces: on a `v*` tag, CI runs `just fetch`, `just release` with the tag as version, signs `scav` and `scav-server`, uploads both with their `.sig` and a `SHA256SUMS` to the GitHub release. A run without the secret fails before building.

- [ ] **Step 1: Write the failing test** `TestSignVerifyRoundTrip` for `sign.go` with a key from `mldsa.GenerateKey(mldsa.MLDSA87())`, checked with `update.Verify`.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.** Generate the real key pair once, by hand, outside this plan, with a `go run ./deploy/release/sign.go -genkey` that prints the seed and writes `release.pub`; commit only `release.pub`.
- [ ] **Step 4: Run** the test, and the workflow with `act` or on a test tag in a fork, and see it pass.
- [ ] **Step 5: Commit** `ci: signed release builds`.

### Task 14: Docs and the hardware run

**Files:**
- Modify: `README.md` (install is one file on each side; Supported combination gains the device plugin; owner reservation sentence now true), `AGENTS.md` (layout, build tags, test counts), `test/hardware/prepare.sh`, `test/hardware/up.sh` (managed mode), `test/hardware/FINDINGS.md` (gaps 1 to 4, 6 and 7 closed, with the commit that closed each)

- [ ] **Step 1:** Update the docs.
- [ ] **Step 2:** Rerun on the hardware: install by copying one `scav` to the donor and one `scav-server` to the server, join, tests 1 (20 runs), 4 and 5a, then `machine update` to a second build. Record hook start time against the 12.5 ms baseline.
- [ ] **Step 3: Commit** `docs: one binary per side, self-update`.
