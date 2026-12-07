# (Sc)avengers

Scavengers shares idle NVIDIA GPUs inside an organisation. Machines join one k3s cluster, other teams run standard Kubernetes Jobs while a card sits idle, and when the owner wants the machine back the borrowed work is killed and the card is theirs again within seconds.

It runs on workstations and servers people already have. One host runs `scav-server`, and joining a machine takes one command. The project is early and not ready for production.

## Who should not use this

Scavengers is for colleagues who already trust each other at work.

- Whoever administers a lending machine is root on it and can inspect everything running there, including data, credentials, and GPU memory. Encryption doesn't help, because a job has to decrypt its data to compute on it.
- Borrowed jobs run in ordinary containers with the NVIDIA driver exposed. There is no VM sandbox.

If either of those is a problem for your workloads, don't use Scavengers for them. A confidential tier with SEV-SNP or TDX and confidential-computing GPUs doesn't exist yet.

## How it works

When an owner runs `scav exec -- python train.py` or `scav reclaim --wait`, the local agent shuts its container gate, waits for in-flight starts to settle, kills every borrowed container, and asks NVML whether any borrowed process is still on a GPU. Only then does it hand the machine over. On an H100 vGPU holding 37 GiB of borrowed memory, reclaim finished in 330 ms at p50 and 836 ms max across 100 runs, see [test/hardware/FINDINGS.md](test/hardware/FINDINGS.md). All of this runs locally, so it works with the Kubernetes API server down and the kubelet stopped. If verification can't prove the GPUs are clear, reclaim reports failure.

- Holds are written to disk before they take effect. The gate opens only when there are none, and a missing or unreadable state file keeps it shut.
- An OCI `createRuntime` hook, `scav-hook`, asks the agent before starting any borrowed container. If the agent says no or can't be reached, the container doesn't start. An NRI plugin checks again right before the task starts.
- Killing goes through containerd and falls back to `cgroup.kill` when containerd is unreachable.
- An owner job started without calling `scav` is spotted on the next poll and triggers the same reclaim.
- The agent holds no Kubernetes credential. Once joined, it reports its phase, holds, and reclaimed pods to `scav-server` over Scavengers' tailnet every `--report-interval`, 5 seconds by default. The reply sends back any admin hold and the pods bound to the node. Reclaim never waits on a report or a reply.
- Losing the server kills nothing. Quota on the server drops after 15 seconds without a report, which only stops new admissions. After `--unreconciled-after`, 5 minutes by default, without a reply, the agent reconciles against the next reply that lists its pods and kills only containers whose pods are gone.

## Supported versions

Each release targets one tested combination. `scav join` checks for cgroup v2 and this exact k3s version, and refuses otherwise.

| Component | Version |
| --- | --- |
| k3s | `v1.37.3+k3s1`, containerd `2.3.7` |
| cgroups | v2 only |
| GPUs | Headless NVIDIA compute cards with no display attached |
| Kueue | `v0.21.0`, applied by the server |
| NVIDIA device plugin | `v0.20.2`, applied by the server |
| Embedded Headscale | `v0.29.1-0.20261204150413-9597398856d5` |
| Embedded Tailscale | `v1.105.0-pre.0.20261112091541-a2da5fbcaa53`, pinned by Headscale |
| Donor host Tailscale | Tested alongside `tailscaled` `v1.106.4` and Headscale `v0.29.8` |

## Installing and operating

Each side ships as one binary, either from a GitHub release or built locally with `just release v0.1.0`. Put `scav-server` on the server host and `scav` on each donor and user workstation. A release `scav-server` bundles k3s, the signed `scav` binary used for agent updates, and its signature. A release `scav` bundles k3s and `scav-hook`. Run `scav version --bundle` or `scav-server version --bundle` to see what a build contains.

See [docs/operating.md](docs/operating.md) for server setup, manual k3s configuration, adding and managing machines, owner commands, admin holds, self-updates, and submitting Jobs with `scav login` and `scav run`.

## Development

### Building

```sh
CGO_ENABLED=1 go build -o scav ./cmd/scav   # with NVML, for real GPU machines
CGO_ENABLED=0 go build -o scav ./cmd/scav   # static binary, fake GPU only
just dev                                    # run scav-server and Vite dev server
just build                                  # build portal frontend and scav-server
just release v0.1.0                         # build release scav and scav-server with bundled k3s
```

`just release` needs Node for the portal. Setting `SCAV_RELEASE_KEY` signs `scav` for agent updates, and pushing a `vMAJOR.MINOR.PATCH` tag runs the signed release workflow in CI. See [deploy/release/README.md](deploy/release/README.md).

### Testing

```sh
go test -race ./...
cd web && npm test
```

The integration suite runs the real binaries on k3s in Docker with a fake GPU, covering 7 agent, 7 controller, 9 server, and 7 admission tests in about 20 to 30 minutes. See [test/integration/README.md](test/integration/README.md) for prerequisites and air-gapped image setup:

```sh
SCAV_IT_IMAGES=/path/to/images go test -tags integration -timeout 60m ./test/integration/
```

### Repository layout

| Path | Description |
| --- | --- |
| `cmd/scav` | `scav` binary, agent, hook, join, leave, login, run, update, and owner commands |
| `cmd/scav-hook` | Standalone OCI `createRuntime` gate hook binary |
| `cmd/scav-server` | `scav-server` binary and admin CLI |
| `internal/agent` | Per-machine agent, reclaim pipeline, pod firewall and DNS, tailnet forwarder |
| `internal/cli` | Owner commands, join, leave, OIDC login and token, `scav run`, self-update |
| `internal/server` | Portal, enrolment, quota and admission controller, API proxy, embedded Headscale, managed k3s |
| `internal/joinproto`, `internal/update`, `internal/extract`, `internal/k3spki`, `internal/version` | Shared protocol, ML-DSA-87 release signing, asset extraction, P-384 PKI, versioning |
| `web` | Portal frontend, React and Vite |
| `deploy/` | Bundled release assets, signing tool, containerd base spec, Kueue and NVIDIA manifests |
| `test/integration`, `test/hardware` | Docker k3s integration suites and real-GPU acceptance run notes |
| `spike/` | Design experiments and findings |
| `docs/` | Operating guide and implementation plans |

## Licence

[EUPL v1.2](LICENSE).

The name is a joke on a certain superhero franchise. The "(Sc)" stays here and on slides. Everywhere else it's Scavengers.
