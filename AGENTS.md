# AGENTS.md

Scavengers shares idle NVIDIA GPUs across an organisation using one k3s cluster and gives a machine back to its owner within seconds. The repo holds the per-machine agent and CLI in `cmd/scav`, the OCI gate hook in `cmd/scav-hook`, the server in `cmd/scav-server`, and the portal frontend in `web`.

## Invariants

These rules always hold. If a change touches one, add a test that fails if it breaks.

- Fail closed. The gate never opens on doubt. A missing, corrupt, or unwritable state file, an unreachable agent, an NVML error, or an unknown process on a GPU all keep the machine held. Errors never read as idle.
- Persist before effect. Every hold change hits disk via temp file, fsync, rename, and directory fsync before the gate changes state.
- Verified reclaim. A reclaim never reports success while a borrowed process still holds a GPU.
- Local reclaim. Reclaim works with the Kubernetes API server down and the kubelet stopped, and doesn't depend on the requesting client staying connected.
- No cluster credentials on the agent. The agent holds no Kubernetes credential.
- Hold lifetimes. An owner hold lasts until `scav release` or until the last `scav exec` session ends, and survives reboots. A hold triggered by an unannounced host GPU job clears when those host jobs exit.
- NRI fails open. NRI is only a second check behind the OCI `createRuntime` hook.

## Build and test

```sh
go build ./...                                      # needs cgo for internal/agent/gpu/nvml
CGO_ENABLED=0 go build ./cmd/scav ./cmd/scav-server # static binaries, NVML disabled
go vet ./... && go vet -tags integration ./test/integration/
go test -race ./...
```

Frontend and formatting checks also run in CI:

```sh
test -z "$(gofmt -l . | grep -v '^web/node_modules/')"
cd web && npm ci && npm run build && npm test
```

`web/dist/.gitkeep` must survive `npm run build`.

Integration tests run the real binaries on k3s in Docker. Set `SCAV_IT_IMAGES` for an air-gapped host, otherwise nodes pull images from registries, see `test/integration/README.md`. All four suites must stay green, 7 agent tests, 7 controller tests, 9 server tests, and 7 admission tests. CI runs unit and frontend tests on every push, and the integration suites on pull requests and nightly. Real-GPU tests live under `test/hardware/` and don't run in CI.

Build tags `release` and `withagent` control embedded binaries. `release` embeds the pinned k3s binary and `scav-hook`, and `withagent` also embeds `scav` and its signature into `scav-server`. `just release <version>` sets both. Without them nothing is embedded and `go test ./...` needs no bundled files. Never pass `-trimpath` to release builds, because Go drops `-ldflags` from build info and agents read binary versions from there.

Any schema change in `internal/server/database/sql/schema.sql` needs a squibble update rule in `db.go` and a migration test in `migrate_test.go`. See `internal/server/database/README.md`.

### Pinned stack

Go 1.27.4 or newer. Don't bump a pin without a reason and a full test run.

- k3s `v1.37.3+k3s1`, containerd `2.3.7`
- NRI `v0.12.0`
- Kueue `v0.21.0`
- NVIDIA device plugin `v0.20.2`
- Embedded Headscale `v0.29.1-0.20261204150413-9597398856d5` and the `tailscale.com` it pins
- Donor-side test tailnet uses Tailscale `v1.106.4` and Headscale `v0.29.8`

Headscale pins matching versions of `tailscale.com`, `wireguard-go`, and `gvisor`, so only upgrade Tailscale by upgrading Headscale. Regenerate `deploy/k3s/base-spec.json` whenever the k3s pin moves. CI runs `deploy/k3s/check-base-spec.sh` on every push, and it prints the command.

## Layout

### Binaries and shared packages

- `cmd/scav` agent, hook entrypoint, join, leave, login, token, run, update, and owner commands
- `cmd/scav-hook` standalone OCI gate hook binary run by containerd's base spec
- `cmd/scav-server` server binary and admin CLI
- `internal/cli` owner CLI, join, leave, login, token, run, and update, with `session` for token storage and `jobspec` for Job manifests
- `internal/joinproto` signed join, leave, and report protocol messages
- `internal/update` ML-DSA-87 release signature verification and binary replacement
- `internal/version` shared binary version reporting
- `internal/extract` hash-verified extraction of embedded binaries
- `internal/k3spki` P-384 certificate and key generation for k3s

### Agent under `internal/agent`

- `state` persisted holds and derived machine phase
- `gate` in-memory container start barrier
- `machine` hold transitions, `scav exec` sessions, and cooldown
- `reclaim` gate, settle, kill, and verify pipeline
- `runtime` CRI client and `cgroup.kill` fallback
- `gpu` GPU interface with `fake` and `nvml` backends
- `owner` polling for host GPU jobs started outside Scavengers
- `proc` mapping host PIDs to container IDs via `/proc`
- `exempt` system namespaces excluded from tenant handling
- `api` hook and owner Unix sockets
- `hook`, `nriplugin` OCI `createRuntime` barrier and NRI second check
- `tailnet` tsnet node and API server forwarder
- `dnat` DNAT rule for the API server virtual address `198.18.0.1`
- `podfw` mangle-table firewall isolating tenant pods
- `podns` bridge-gateway DNS server and `/run/scav/resolv.conf`
- `statelock` lock preventing agent, join, and leave from running concurrently
- `daemon` startup wiring and k3s agent supervision
- `report` periodic reports to the server and reclaimed pod tracking
- `join` `scav join` and `scav leave`

### Server under `internal/server` and frontend

- `tailnet` embedded Headscale and the server's tsnet node
- `enrol` machines, incarnations, pod CIDR allocation, and retirement
- `k3s` bootstrap tokens, node labels, and node deletion
- `k3shost` managed k3s host setup and supervision
- `agentapi` signed report and update endpoints over the tailnet
- `controller` Kueue quota, node taints, reclaimed pod conditions, tenancy, and admission policies, with `celtest` for policy CEL unit tests
- `authz` Kubernetes authorization webhooks and config generator
- `k8sproxy` authenticating impersonation proxy to the k3s API server
- `api` portal and enrolment HTTP handlers
- `auth`, `admin`, `middleware`, `clientip`, `frontend`, `database`, `types`, `tasks` copied from `juango` v0.5.0, see `internal/server/README.md` for local changes
- `web` React and Vite portal frontend, built by `just build` before `scav-server`

### Deployment, tests, and spikes

- `deploy/bundle` embedded release assets, fetched by `just fetch` and checked against `pins.go`
- `deploy/release` release public key and ML-DSA-87 signing tool
- `deploy/k3s` containerd drop-in and base runtime spec
- `deploy/kueue`, `deploy/nvidia` pinned cluster manifests
- `test/integration` k3s-in-Docker harness, suites, and `fakeidp` OIDC test provider
- `test/hardware` real-GPU acceptance test scripts and run notes
- `spike/*/FINDINGS.md` experiments settling design risks, tun vs tsnet, NRI failing open, Kueue, P-384 certs. Read them before changing those areas. Spike code is throwaway and never imported.

## Workflow

- Settle risky design questions with a spike in `spike/` stating clear pass and fail conditions before writing a plan in `docs/superpowers/plans`.
- Follow TDD. Write a failing test first, verify it fails, then implement.
- Make small commits prefixed by area, `agent:`, `cli:`, `test:`, `spike:`, `deploy:`, `server:`, `docs:`.
- Test-only hooks must stay harmless in production and log a warning when used. Currently these are `--gpu=fake-mirror`, `--gpu-fake-extra`, `/run/scav/hook-delay`, `scav agent --release-pub`, `scav-server serve --agent-release`, and `scav-server machine update --agent-release`.

## Writing

Write directly and economically across docs, comments, commit messages, and CLI output.

- Short sentences. If a paragraph can be one sentence, make it one. Don't repeat yourself.
- Never use em or en dashes, and don't swap in colons or parentheses instead. Use a comma or start a new sentence.
- No preambles, hedging, corporate cushioning, bold lead-ins on paragraphs, or closing summaries.
- Avoid AI-sounding patterns. No "no X, no Y, just Z", no "it's not X, it's Y", no reflexive groups of three, no runs of clipped fragments, and no stock words like load-bearing, delve, lean into, genuinely, quietly, nuanced, or "here's the thing".
- Keep rhythm irregular and let most paragraphs end flat.
- Boring titles. Prefer real numbers and exact commands over adjectives.
- Keep CLI output terse, like `machine is yours (31ms)` and `reclaim failed: <reason>`.
