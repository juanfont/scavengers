# (Sc)avengers

Scavengers shares idle GPUs inside an organisation. Machines join one Kubernetes cluster, other teams run standard Jobs on a GPU while its owner isn't using it, and when the owner wants the machine back the borrowed work is killed and the card is theirs again within seconds.

It runs on workstations and servers people already have. An organisation runs one small server, and joining a machine takes one command.

Scavengers is early. What exists today is the agent that runs on each machine. The server, the controller and the join flow are next. Nothing here is ready for production.

## The promise

An owner who runs `scav exec -- python train.py` or `scav reclaim` gets their machine back in seconds. The agent shuts a gate so no borrowed container can start, kills every borrowed container on the machine, checks on the GPU that nothing borrowed is left, and only then hands over. All of that is local: it works with the Kubernetes API server down and the kubelet stopped.

A reclaim that can't be verified is reported as failed. It is never reported as a success.

## Who should not use this

Scavengers is for colleagues who already trust each other at work.

- Whoever administers a lending machine is root on it and can see everything that runs there: data, credentials and memory, including GPU memory. Encryption doesn't change that, because a job has to decrypt its data to compute on it.
- Borrowed jobs run in ordinary containers with the NVIDIA driver exposed. There is no sandbox.

If either of those is a problem for your data, don't lend or borrow through Scavengers. A confidential tier for servers with SEV-SNP or TDX and confidential-computing GPUs is a later idea, not a feature.

## Supported combination

One tested combination per release. Preflight will reject anything else once the join flow exists.

| Component | Version |
| --- | --- |
| k3s | v1.37.3+k3s1 (containerd 2.3.7) |
| cgroups | v2 only |
| GPUs | NVIDIA compute cards that don't drive a display |
| Kueue | v0.21.0 (for the controller, not yet built) |
| Headscale | v0.29.8 (embedded in the server, not yet built) |

## How the agent works

- Holds are kept on disk and written before they take effect. The gate is open only when there are none. A missing or unreadable state file keeps it shut.
- An OCI `createRuntime` hook asks the agent before any borrowed container starts. If the agent doesn't answer yes, the container doesn't start. An NRI plugin checks again right before the task starts.
- Reclaim is gate, settle, kill, verify. Kill goes through containerd and falls back to `cgroup.kill` when containerd is unreachable. Verify asks NVML which processes hold each card.
- An owner job started without telling Scavengers is noticed within a poll and reclaimed the same way.
- The agent holds no Kubernetes credential.

## Building

```
CGO_ENABLED=1 go build -o scav ./cmd/scav     # with NVML, for real machines
CGO_ENABLED=0 go build -o scav ./cmd/scav     # static, fake GPU only (used by the integration tests)
```

## Commands

On a lending machine, as root:

```
scav agent
```

As the machine's owner (member of the `scav` group):

```
scav status
scav reclaim --wait
scav exec -- python train.py
scav release
scav pause
scav resume
```

## Tests

```
go test -race ./...
```

The integration suite runs the real binary on k3s in Docker with a fake GPU and covers acceptance tests 1 to 7. See [test/integration/README.md](test/integration/README.md) for the images it needs.

```
SCAV_IT_IMAGES=/path/to/images go test -tags integration -timeout 40m ./test/integration/
```

## Repository

| Path | What |
| --- | --- |
| `cmd/scav` | the binary: agent, hook and owner commands |
| `internal/agent` | the agent's packages |
| `internal/cli` | owner commands |
| `deploy/k3s` | containerd drop-in and base runtime spec for the gate hook |
| `test/integration` | k3s-in-Docker harness and acceptance tests |
| `spike/` | experiments that settled design risks, with their findings |
| `docs/superpowers/plans` | implementation plans |

## Licence

[EUPL v1.2](LICENSE).

The name is a joke on a certain superhero franchise. The "(Sc)" stays here and on slides. Everywhere else it's Scavengers.
