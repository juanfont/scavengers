# Gate spike findings

5 December 2026. k3s v1.37.3+k3s1 in Docker, containerd 2.3.7-k3s1 with NRI v0.12.2, runc. No GPU, so verification checks containers and not NVML.

The OCI `createRuntime` hook works as the execution barrier on this stack. Use it as the barrier, NRI `StartContainer` as a second check, and the reaper as cleanup.

## How it is wired

A containerd drop-in in `config-v3.toml.d/` sets `base_runtime_spec` on the runc runtime. That spec carries one `createRuntime` hook, `gatespike hook`. The hook lets sandboxes, non-CRI containers and system namespaces through on its own. Everything else asks the agent over a Unix socket, and anything short of a yes exits 1, which fails `runc create`.

The agent holds the gate. Admissions and shutting take the same mutex, and the state is fsynced before it takes effect. Reclaim is gate, settle, kill, verify, all through the CRI socket, so the API server and kubelet play no part.

## Results

| Test | Hook only | Hook and NRI |
| --- | --- | --- |
| 4. Start held just after the hook, then reclaim | Pass. The container ran a few ms before it was killed | Pass. Refused at StartContainer, never ran |
| 5a. Agent killed mid-reclaim | Escaped. Ran about 3 s, reaped 48 ms after the agent returned | Same |
| 5b. Node rebooted while held | Pass. 4 refusals, no starts | Pass. 11 refusals, no starts |
| 6. Sidecars restart during a hold | Pass. 6 refusals in 20 s, native sidecar included | Pass |
| Reclaim latency, 100 runs | | p50 37 ms, p95 39 ms, max 44 ms |

9 ms of every reclaim is the fsync of the state file.

## What we learned

**NRI fails open.** If a plugin crashes or takes longer than the 2 s request timeout, NRI closes it and the start goes ahead (`nri/pkg/adaptation/plugin.go:814` in v0.12.0). The default validator's `required_plugins` only runs at CreateContainer, and it honours a toleration annotation that admission would have to forbid in tenant namespaces. NRI can narrow the window. It can't be the barrier.

**The hook fails closed by construction.** With the agent down, after a reboot or with no state file, no tenant container starts. Tests 5b and the smoke test show it.

**The hook runs at `runc create`, before NRI StartContainer and `task.Start`.** On its own it leaves a few milliseconds where an admitted container runs before the kill. On a GPU that's enough to allocate memory, which verification would catch and retry. With NRI on, the window is gone while the agent is alive.

**An admitted start can outlive the agent.** If the agent dies between admitting a start and that start completing, the container runs until the agent comes back, and the reaper kills it on its first pass. The owner's reclaim returned an error, so no handover happened and the promise holds. For v0.1 that's acceptable, with systemd restarting the agent and the reaper running before the socket opens. Persisting in-flight admissions buys nothing, since the reaper kills every tenant container while the gate is shut anyway.

**A refusal is a failed Pod.** Under `restartPolicy: Never` a refused start is a terminal `StartError`, and it costs a Job retry exactly like a reclaim. Refusals should be rare once the controller taints held nodes, but after a reboot every tenant Pod bound to the node fails this way. This belongs with the prototype item on telling a reclaim from a real failure.

**`base_runtime_spec` replaces containerd's default spec.** It has to be generated from the pinned containerd and shipped in the release bundle. The k3s drop-in directory merges it fine.

## Open, for the GPU run

- GPU pods use the `nvidia` runtime handler, and this spike only set the spec on `runc`. Every runtime handler on the node needs the hook, and admission must pin `runtimeClassName` so a tenant can't pick one without it.
- The NVIDIA container toolkit adds its own hook in legacy mode. Both hooks have to coexist. CDI mode avoids the question.
- Verification through NVML, on a card a borrower has filled.
- The agent should open its socket only after the first reaper pass. Today it opens first, which is harmless because the gate loads shut, but the order should match the design.

## Running it

The spike's code and scripts were removed once test/integration covered them, and live on in git history. These were the commands:

```
CGO_ENABLED=0 go build -o /some/dir/gatespike ./spike/gate
spike/gate/node/up.sh /some/dir [airgap-images-dir]
spike/gate/tests/t4-start-in-window.sh [--nri]
spike/gate/tests/t5-restart-and-reboot.sh [--nri]
spike/gate/tests/t6-sidecar-restart.sh [--nri]
spike/gate/tests/latency.sh [--nri]
```

The images dir needs `k3s-airgap-images-amd64.tar.zst` for the k3s version and `busybox.tar` from `docker save busybox:1.37`. On this dev host Docker containers have no outbound network, so the node runs air-gapped.
