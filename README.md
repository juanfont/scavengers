# (Sc)avengers

Scavengers shares idle GPUs inside an organisation. Machines join one Kubernetes cluster, other teams run standard Jobs on a GPU while its owner isn't using it, and when the owner wants the machine back the borrowed work is killed and the card is theirs again within seconds.

It runs on workstations and servers people already have. An organisation runs one small server, and joining a machine takes one command.

Scavengers is early. What exists today is the agent that runs on each machine, the server and the join flow. The controller is next. Nothing here is ready for production.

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
| Headscale | v0.29.8 (embedded in the server) |
| Tailscale | v1.106.4 |

## How the agent works

- Holds are kept on disk and written before they take effect. The gate is open only when there are none. A missing or unreadable state file keeps it shut.
- An OCI `createRuntime` hook asks the agent before any borrowed container starts. If the agent doesn't answer yes, the container doesn't start. An NRI plugin checks again right before the task starts.
- Reclaim is gate, settle, kill, verify. Kill goes through containerd and falls back to `cgroup.kill` when containerd is unreachable. Verify asks NVML which processes hold each card.
- An owner job started without telling Scavengers is noticed within a poll and reclaimed the same way.
- The agent holds no Kubernetes credential.

## Running the server

`scav-server` is the portal, the machine registry and an embedded Headscale. It needs a k3s server on the same host.

Copy `config.example.yml` to `config.yml` and fill it in. The keys that matter:

- `listen_addr`, `advertise_url` and `portal.tls_cert`, `portal.tls_key`. With both portal keys set the portal serves HTTPS. `scav join` speaks only HTTPS, so without them put a TLS proxy in front and point `advertise_url` at it.
- `oidc.*` for sign-in, and `session.authentication_key` and `session.encryption_key`.
- `tailnet.*` for Headscale. It listens on its own port, `tailnet.listen_addr`, and agents reach it at `tailnet.server_url`. It needs a real TLS certificate, `tailnet.tls_cert` and `tailnet.tls_key`, for that address.
- `k3s.binary`, `k3s.kubeconfig` and `k3s.api_upstream` say how the server talks to k3s.

Run k3s with the flags listed in `config.example.yml`. The server, not k3s, hands each node its pod range from `10.40.0.0/13`.

```
scav-server serve -c config.yml
```

`just dev` runs the server and the Vite dev server together. `just build` builds the frontend and the binary.

## The first admin

Sign in once through the portal, then from the server:

```
scav-server make-admin you@example.com -c config.yml
```

`scav-server list-admins` and `scav-server remove-admin` do the rest.

## Adding a machine

An admin adds a machine in the portal, or from the server:

```
scav-server machine add --owner alice@example.com --class rtx4090-24g -c config.yml
```

It prints a one-time join token.

## Joining a machine

On the machine, as root:

```
echo "$TOKEN" | scav join --server https://scav.example.com:8080
```

Add `--ca ca.pem` when the server's certificate comes from a private CA. `scav` must be installed at `/opt/scav/bin/scav`, because the base runtime spec points the gate hook there. Build it with cgo so it has NVML.

Join writes the machine's identity, the containerd drop-in, the base runtime spec, the island CNI config and the k3s agent config. Then start the agent with `scav agent`, which supervises k3s. The node registers without tenant labels. An admin approves it in the portal, or on the server:

```
scav-server enrolment approve <machine id> -c config.yml
```

After approval the node gets its labels and can lend. To take a machine out, run `scav leave` as root. It tells the server, which deletes the node and expires the tailnet node, then removes what join wrote.

Run the agent under systemd with `KillMode=process`. Otherwise restarting `scav` kills k3s's containers.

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
| `cmd/scav` | the binary: agent, hook, join, leave and owner commands |
| `cmd/scav-server` | the server binary |
| `internal/agent` | the agent's packages |
| `internal/cli` | owner commands, join and leave |
| `internal/server` | the portal, enrolment, embedded Headscale and k3s glue |
| `internal/joinproto` | the join and leave protocol |
| `web` | the portal frontend |
| `deploy/k3s` | containerd drop-in and base runtime spec for the gate hook |
| `test/integration` | k3s-in-Docker harness and acceptance tests |
| `spike/` | experiments that settled design risks, with their findings |
| `docs/superpowers/plans` | implementation plans |

## Licence

[EUPL v1.2](LICENSE).

The name is a joke on a certain superhero franchise. The "(Sc)" stays here and on slides. Everywhere else it's Scavengers.
