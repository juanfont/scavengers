# Hardware run, 7 December 2026

One donor machine and one server, the first run on a real GPU.

- Donor: a VMware VM, Ubuntu 24.04, kernel 6.8, 12 vCPUs, 78 GB RAM, cgroup v2. GPU is an NVIDIA H100-40C vGPU profile (time-sliced half of an H100, no MIG), guest driver 580.126.09, licensed. The machine already runs its own kernel-mode Tailscale on another Headscale tailnet, and an owner service (vLLM) that uses 35 GB of the card.
- Server: k3s and scav-server in a privileged Docker container on another VM, started by `up.sh`, with a private CA. The fake identity provider from the integration tests signs users in.
- Pins as in README.md, NVIDIA Container Toolkit 1.20.2, NVIDIA k8s-device-plugin v0.20.2. Agent cooldown set to 20 s so runs don't wait 10 minutes each.

## Results

| # | Test | Result |
| --- | --- | --- |
| 1 | `scav exec` with a borrower holding 37 GiB, 100 runs | Pass, 100 of 100. The owner's command got 30 GiB every time. Machine yours in p50 330 ms, p95 358 ms, max 836 ms, min 283 ms. Whole command with PyTorch start p50 2.4 s, max 3.7 s |
| 2 | Unannounced owner job, 10 runs | Pass. The owner job had 30 GiB 2.4 to 3.2 s after it started. Its first 6 to 16 allocation attempts failed with out of memory, until the agent's next poll saw it and the reclaim, 330 to 377 ms, freed the card. An owner job that doesn't retry fails |
| 3 | Reclaim with the API server paused, 3 runs, and with the kubelet frozen, 3 runs | Pass. 316 to 382 ms with the API server down, 324 to 347 ms with the kubelet stopped |
| 4 | A start held 5 s just after its hook, then a reclaim | Pass. Reclaim waited for the start to settle, NRI refused it, no container ran. Reclaim took 5.2 s, the length of the held start |
| 5a | The agent killed mid-reclaim and started 9 s later | Pass. Sampled every 100 ms, no tenant container ran. The agent came back owner-held from its state file and the hook refused the pod's next start. The `scav reclaim --wait` client got `EOF` |
| 5b | Reboot while the owner holds the machine, a borrower Job waiting | Pass. The agent started at boot, loaded owner-held from its state file 6 s after boot, and no tenant container was created after boot |
| 7 | Owner memory already on the card at verify | Pass, inside test 2: the owner's process held its context while verify ran |
| 8 | One Job reclaimed seven times, once during an API outage | Pass. Six reclaims marked their pods and cost nothing. The one during the outage could not be marked, `failed=1`, as designed. The Job kept running |
| 9 | Owner's team's own Job displaced | Pass. All runs used a Job from the machine's own team |
| 17 | Borrower pins its CPUs, fills its memory, hammers disk | Pass for these three, see below. The fork part was not run |
| 6, 10 to 16 | | Not run. 6 and 12 to 15 are covered in Docker. 10 and 11 need the checkpoint contract. 16 would upgrade a licensed vGPU driver on a shared machine |

Test 17, owner probes, p50 and max:

| Probe | Idle | Under stress |
| --- | --- | --- |
| CPU task | 52, 60 ms | 75, 118 ms |
| 64 MiB direct write | 120, 204 ms | 172, 960 ms |
| process start | 4, 6 ms | 5, 13 ms |

## What works on real hardware

- NVML in a vGPU guest. The agent saw vLLM as a host job and held the machine, and verify read the card in 2 to 7 ms.
- The gate hook on the `nvidia` runtime, after the fix on this branch. containerd lists the `nvidia` handler with the base spec and `nvidia-container-runtime`.
- Joining with the donor's own Tailscale up. The donor's tailnet stayed as it was.
- Approval, labels, taints, Kueue quota following the machine, users through the proxy, `scav run`.

## Gaps found

1. Nothing advertised `nvidia.com/gpu`. The run used NVIDIA's device plugin as a DaemonSet in `kube-system`, with tolerations for `scav.dev/pending` and `scav.dev/held` and `runtimeClassName: nvidia`. Decided: v0.1 ships NVIDIA's plugin, applied by scav-server with those settings and a pinned version. Closed in 1f68aed.
2. The drop-in only covered `runc`. Fixed here for `nvidia`. Any other handler k3s finds, such as `nvidia-experimental` or `crun`, would still start without the hook. Admission pins the runtime class for tenants, so this is a second line only. Closed for `nvidia` in 00487d4, on the earlier hardware branch. Other handlers are still not covered.
3. No pod PID limit and no owner reservation. `scav join` writes no `pod-max-pids`, `kube-reserved` or `system-reserved`, so the node offers all 12 CPUs and 82 GB, and a fork bomb could take the host's PIDs. README.md says allocatable has the owner's reservation taken out. It doesn't yet. Closed in 5fdc53b.
4. A start the gate refuses fails its pod without `scav.dev/Reclaimed`, so it costs a Job retry. Closed in 464e996 and a379829.
5. Each reclaim pushes a Job's next start further out. Kubernetes doubles the wait between replacement pods even for failures the Job ignores, and Kueue evicts the workload when no pod appears within its 120 s `waitForPodsReady` and requeues it. After six reclaims the Job's next pod came 10.5 minutes after the last reclaim. Closed in 5c40af9, see spike/requeue/FINDINGS.md.
6. The server's own tailnet node checks Headscale's certificate. With a private CA, scav-server needs the CA, here through `tailnet.ca_file`. Closed in a0bc887.
7. `scav reclaim --wait` prints `scav: reclaim: EOF` when the agent dies mid-reclaim. It could say that the agent went away and the machine is still held. Closed in 464e996 and a379829.

## Other notes

- The first reboot left the agent's systemd unit file missing while its enable symlink stayed. It was written again and survived the second reboot. Cause unknown, but a deploy should check the unit after a reboot.

## vGPU notes

- A single 32 GiB allocation fails in a vGPU guest even with 38 GiB free. Allocations of 1 GiB work.
- Once, about ten minutes after the owner's service freed 35 GB, the guest driver stopped scrubbing freed memory (`_scrubWaitAndSave: Timed out`, `NV_ERR_TIMEOUT`), and no process on the host or in a container could allocate. A reboot cleared it. After the reboot the same sequence, the owner's service freeing memory and a container taking it, worked every time, more than 120 times. Cause unknown.

## Baseline for embedding k3s

`scav` is 64 MB. Starting it and exiting takes p50 12.5 ms, p95 19.9 ms, 200 runs. `scav status`, start plus one socket round trip, p50 15.0 ms, p95 22.5 ms.

## Release build rerun, 8 December 2026

Same two machines, now installed from one signed `scav` v0.1.0 and one `scav-server` v0.1.0, built with `just release` and a throwaway signing key. scav-server ran its carried k3s in managed mode. The agent ran k3s and the hook from `/var/lib/scav/bin`. Default 10 minute cooldown.

| # | Test | Result |
| --- | --- | --- |
| 1 | `scav exec` with a borrower holding 37 GiB, 20 runs | Pass, 19 of 19 with a borrower. The owner's command got 30 GiB every time. Machine yours in 305 to 342 ms, p50 322 ms. One run started before the borrower was up and is not counted |
| 4 | A start held 6 s in the hook, then a reclaim | Pass. No tenant container ran. Reclaim took 6.22 s, settle 6.08 s, kill 135 ms, verify 3 ms |
| 5a | The agent killed mid-reclaim | Pass. systemd started it again 2 s later, owner-held from its state file. Sampled every 100 ms, no tenant container ran. The refused start was reported as reclaimed. The client said `reclaim failed: the agent stopped before answering, check scav status` |
| Update | Server swapped to v0.1.1, then `machine update` | Pass. The agent fetched and verified v0.1.1 over the tailnet in 74 s, pointed the base spec at `/var/lib/scav/bin/v0.1.1/scav-hook`, exited 75 and came back in cooldown. `v0.1.0` was removed. The node stayed Ready, and the next two GPU pods were admitted by the new hook. `scav update` took the user CLI from v0.1.0 to v0.1.1 |

Also checked on this run:

- Certificates. All server certificates are P-384 apart from k3s's RSA 2048 loopback certificate. Agent certificates, the kubelet on 10250 and service account tokens are P-384.
- The API server refuses connections on the server's network address.
- The device plugin applied by scav-server runs on the donor and advertises `nvidia.com/gpu: 1`. Allocatable CPU is 10 of 12, with the owner's reservation taken out.
- `tailnet.ca_file` lets the server's tailnet node trust Headscale's private CA. The donor still needs that CA in its system roots, because `scav join --ca` covers the portal only.
- Start and exit times, 300 runs each. `scav-hook` p50 11.2 ms, p95 17.0 ms. The 151 MB `scav` with k3s inside p50 12.2 ms, p95 20.1 ms, against the 12.5 ms baseline above.
- `scav join` refuses a hand-written unit left from an earlier install, and `scav leave` leaves a unit and binary it didn't write.
- No scrubbing timeouts in the guest driver on this run.
