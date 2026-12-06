# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

Scavengers lends idle GPUs to a k3s cluster and gives a machine back to its owner within seconds. Today the repo holds the per-machine agent (`scav`). The server, controller, join flow and admission come in later plans.

## Rules that are not negotiable

- **Fail closed.** The gate never opens on doubt. A missing, corrupt or unwritable state file, an unreachable agent, an NVML error or an unknown container on the card all keep the machine held. An error never reads as idle.
- **Persist before effect.** Every hold change is written (temp file, fsync, rename, directory fsync) before the gate moves.
- **A reclaim never reports success while a borrowed process holds the GPU.**
- **Reclaim is local.** It must work with the API server down and the kubelet stopped. It never depends on the client that asked for it staying connected.
- **The agent holds no Kubernetes credential.**
- **The owner hold** lasts until `scav release`, or until the last `scav exec` session ends, and survives a reboot. A hold that came from a host job clears itself when the jobs end.
- **NRI fails open,** so it is only ever a second check behind the OCI hook.

If a change touches one of these, add a test that would fail if the rule broke.

## Build and test

```
go build ./...                       # needs cgo for internal/agent/gpu/nvml
CGO_ENABLED=0 go build ./cmd/scav    # static binary, NVML disabled
go vet ./... && go vet -tags integration ./test/integration/
go test -race ./...
```

Integration tests run on k3s in Docker and need an air-gapped images directory (see `test/integration/README.md`). They take a few minutes and must stay 7/7.

Go 1.27.4 or newer. Pinned stack: k3s v1.37.3+k3s1, containerd 2.3.7, NRI v0.12, Kueue v0.21.0, Tailscale v1.106.4, Headscale v0.29.8. Don't bump a pin without a reason and a test run.

## Layout

- `internal/agent/state` holds and the derived machine phase
- `internal/agent/gate` the in-memory barrier
- `internal/agent/machine` holds drive the gate, sessions, cooldown
- `internal/agent/reclaim` gate, settle, kill, verify
- `internal/agent/runtime` CRI client and `cgroup.kill` fallback
- `internal/agent/gpu` interface, `fake` and `nvml` backends
- `internal/agent/owner` detects owner jobs started outside Scavengers
- `internal/agent/api` hook and owner sockets
- `internal/agent/hook`, `internal/agent/nriplugin` the barrier and the second check
- `internal/agent/tailnet` the tsnet node and the forwarder to the API server
- `internal/agent/dnat` the DNAT rule for the API server's virtual address
- `internal/agent/daemon` wiring and startup order, and the supervised k3s agent
- `internal/cli`, `cmd/scav` owner commands and the binary

`spike/*/FINDINGS.md` record why the design is what it is (tun mode vs tsnet, NRI failing open, Kueue behaviour). Read them before changing those areas. Spike code is throwaway and not imported by anything.

## How work is done here

- Risky design questions get a spike with stated pass and fail conditions before any plan. Implementation follows a written plan in `docs/superpowers/plans`.
- TDD: write the failing test, watch it fail, then implement.
- Small commits, prefixed by area: `agent:`, `cli:`, `test:`, `spike:`, `deploy:`.
- Test-only hooks (`--gpu=fake-mirror`, `--gpu-fake-extra`, the hook delay file) must stay harmless in production and log when used.

## Writing

All prose (docs, comments, commit messages, CLI output) is short and plain. No em or en dashes, and no colons or parentheses used in their place. No filler, no closing summaries. Boring titles. CLI messages look like `machine is yours (31ms)` and `reclaim failed: <reason>`.
