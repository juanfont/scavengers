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

## Installing

Each side ships as one binary, either from a GitHub release or built locally with `just release v0.1.0`. Put `scav-server` on the server host and `scav` on each donor and user workstation. A release `scav-server` bundles k3s, the signed `scav` binary used for agent updates, and its signature. A release `scav` bundles k3s and `scav-hook`. Run `scav version --bundle` or `scav-server version --bundle` to see what a build contains.

## Server setup

`scav-server` runs the web portal, machine registry, embedded Headscale tailnet, Kubernetes API proxy, authorization webhook, and quota controller, and supervises k3s on the same host.

### Configuration

Copy [config.example.yml](config.example.yml) to `config.yml` and fill it in. The sections that matter:

- `listen_addr`, `advertise_url`, `portal.tls_cert`, and `portal.tls_key`. `scav join` only speaks HTTPS, so either give the portal a TLS certificate or put a TLS proxy in front and point `advertise_url` at it.
- `oidc.*` and `session.*`. Register a second, public OIDC client with no secret for `scav login`, allowing authorization code with PKCE redirecting to `http://127.0.0.1` on any port, plus the device flow if users need `--device`. Set `oidc.cli_client_id`, required, and `oidc.groups_claim`, `groups` by default. The API proxy refuses tokens minted for the portal's client.
- `tailnet.*` for the embedded Headscale. It listens on its own port, `tailnet.listen_addr`, with a real TLS certificate in `tailnet.tls_cert` and `tailnet.tls_key`. Set `tailnet.ca_file` if you use a private CA so the server's own tailnet node trusts it.
- `classes`, `slots`, and `teams`. `classes` lists allowed GPU classes such as `rtx4090-24g`, `slots` sets the CPU and memory paired with one GPU of each class, and `teams` maps each team namespace name to an identity provider `group`. A team name can't reuse an existing namespace like `default` or `kube-system`.
- `node.pod_max_pids`, 4096 by default, and `node.reserve`, 2 CPUs and 4Gi by default. Sent during enrolment and written to each donor's k3s agent config as `pod-max-pids` and `system-reserved` so owner resources stay out of allocatable quota.
- `tenant.egress_cidrs`, empty by default, which blocks all outbound pod traffic except DNS.
- `data_dir`, `/var/lib/scav-server` by default, and `k3s.*` for how the server runs and reaches k3s.

Back up both the SQLite database and `tailnet.data_dir`, including its `server-tsnet` directory. Agents dial the server at the tailnet address recorded when they joined. Losing `server-tsnet` registers a new address and forces every joined machine to leave and join again.

### Running the server

Run as root:

```sh
scav-server serve -c config.yml
```

With `k3s.managed: true`, the default in release builds, `scav-server` prepares the host, writes the authorization webhook config, and starts k3s with the flags listed in [config.example.yml](config.example.yml). Once the server node is Ready, waiting up to 3 minutes, it replaces k3s's initial P-256 certificates with P-384 ones and applies Kueue, see [deploy/kueue/README.md](deploy/kueue/README.md), and NVIDIA's device plugin. Kueue is pinned to the control-plane node and the device plugin is kept off it. Both manifests are re-applied on every start.

Managed mode needs root, `ip`, `nft`, kernel `nf_tables`, and dummy link support, and refuses to touch an existing `/opt/cni/bin` that isn't a symlink to `/var/lib/rancher/k3s/data/cni`. If k3s exits, the server restarts it after 5 seconds. k3s logs go to `<data_dir>/k3s.log` with the previous run in `k3s.log.1`. A dev build without bundled k3s needs `k3s.binary` set.

### First admin

Sign in once through the web portal, then promote your account from the server:

```sh
scav-server make-admin you@example.com -c config.yml
```

`scav-server list-admins` and `scav-server remove-admin` handle the rest.

### Manual k3s setup with `k3s.managed: false`

If you run k3s yourself, start it with the flags listed in [config.example.yml](config.example.yml) and set up four things beforehand. The server assigns each donor's pod CIDR from `10.40.0.0/13`, and k3s binds to `198.18.0.1:6443` plus loopback.

1. Put the API server virtual address, `198.18.0.1`, on a dummy interface. Agents reach it through Scavengers' tailnet.

   ```sh
   ip link add scav-vip type dummy
   ip addr add 198.18.0.1/32 dev scav-vip
   ip link set scav-vip up
   ```

2. Block external access to ports `6443` and `6444` with nftables. Kubernetes can't revoke client certificates from retired nodes, and kube-proxy enables `route_localnet` which exposes `127.0.0.1:6444`, so the network can't be a second way in. Load this table at boot before k3s starts, adjusting `cni0` if your bridge name differs, and check that `nc -z -w 3 <server> 6443` fails from another machine.

   ```sh
   nft -f - <<'NFT'
   table inet scav-apiserver {
     chain input {
       type filter hook input priority filter; policy accept;
       iifname != { "lo", "cni0" } tcp dport { 6443, 6444 } drop
     }
   }
   NFT
   ```

3. Write a bridge CNI config for the server node outside `10.40.0.0/13`, since flannel is off. Managed mode uses `k3s.server_pod_cidr`, `10.39.255.0/24` by default.

   ```sh
   mkdir -p /etc/cni/net.d /opt/cni
   ln -sfn /var/lib/rancher/k3s/data/cni /opt/cni/bin
   cat > /etc/cni/net.d/10-island.conflist <<'JSON'
   {"cniVersion":"1.0.0","name":"island","plugins":[
    {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
     "ipam":{"type":"host-local","ranges":[[{"subnet":"10.39.255.0/24"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
    {"type":"portmap","capabilities":{"portMappings":true}}]}
   JSON
   ```

4. Generate the authorization webhook config and pass the printed `--kube-apiserver-arg=authorization-config=<dir>/authz.yaml` flag to k3s.

   ```sh
   scav-server k3s authz-config --dir /etc/scav-server/k3s
   ```

   Pass `--listen` if `k3s.authz_listen` differs from `127.0.0.1:7445`. The loopback HTTP webhook runs ahead of Node and RBAC authorizers, denies retired or unknown machine nodes, and restricts the proxy service account to impersonating `oidc:` users and `scav:` groups. If the webhook goes down, the server node and admins keep working, while the firewall still blocks retired nodes on the network.

## Managing machines

### Adding, joining, and approving

Add a machine on the portal's Machines page or from the server:

```sh
scav-server machine add --owner alice@example.com --class rtx4090-24g --team team-a -c config.yml
```

This prints a one-time join token valid for 15 minutes. Issue a replacement token for an existing machine with `scav-server machine token <machine id> -c config.yml`, or change its team with `scav-server machine team <machine id> <team> -c config.yml`. Passing an empty team clears it. A machine with no team, or with a team or class missing from `config.yml`, doesn't lend.

On the donor machine, join as root:

```sh
echo "$TOKEN" | scav join --server https://scav.example.com:8080
```

Add `--ca ca.pem` if the portal uses a private CA. That covers the portal only; Headscale's certificate at `tailnet.server_url` is always checked against system root CAs. Dev builds without bundled binaries also need `--k3s` and `--hook`. If leftover k3s node identity files exist on the host, pass `--force-clean` to remove them and Scavengers' `cni0` bridge.

`scav join` extracts k3s and `scav-hook` into `/var/lib/scav/bin/<version>/`, installs `/opt/scav/bin/scav`, and writes the containerd drop-in, base runtime spec, island CNI config, k3s agent config, and `/etc/systemd/system/scav-agent.service`. Start the agent within 10 minutes, before k3s's bootstrap token expires:

```sh
systemctl enable --now scav-agent
```

The systemd unit must keep `KillMode=process`, otherwise restarting `scav-agent` kills running k3s containers. If the gate hook binary is missing, the agent holds the machine with reason `hook` and won't start k3s until it's back.

New nodes register tainted with `scav.dev/pending:NoSchedule`. Approve the machine in the portal or from the server to label the node and clear the taint:

```sh
scav-server enrolment approve <machine id> -c config.yml
```

The portal's Machines page shows each machine's class, team, owner for admins, node, last report time, active holds, admin note, and whether it is `lending` or why it isn't.

### Owner commands

Members of the `scav` group control their own machine locally:

```sh
scav status                  # phase, active holds, in-flight starts
scav reclaim --wait          # take the machine back and wait until verified
scav exec -- python train.py # reclaim, run command, release when it exits
scav release                 # release owner hold, lending resumes after cooldown
scav pause                   # stop lending until resume
scav resume                  # lend again
```

`scav agent` flags worth knowing are `--report-interval`, 5s, `--cooldown`, 10m, and `--unreconciled-after`, 5m. Run `scav agent -h` for the rest.

### Admin holds

An admin can hold one machine, dropping its quota immediately, reclaiming it on its next report, and showing the note to the owner, or pause every new admission cluster-wide without touching running pods:

```sh
scav-server machine hold <machine id> --note "disk swap" -c config.yml
scav-server machine release <machine id> -c config.yml

scav-server hold --all -c config.yml
scav-server release --all -c config.yml
```

Both are stored in the database and survive server restarts.

### Updating

`scav-server` serves the signed `scav` binary bundled inside it. Trigger agent updates from the portal or CLI. Update one machine first and verify its reported version before updating all of them:

```sh
scav-server machine update <machine id> -c config.yml
scav-server machine update --all -c config.yml
```

On its next report, the agent downloads `scav`, verifies its ML-DSA-87 signature against `deploy/release/release.pub`, extracts the new k3s and hook binaries, and restarts with exit code 75. Updates don't run during a reclaim or an active `scav exec` session, and dev builds never self-update.

The old binary stays at `/opt/scav/bin/scav.old` until the new agent starts k3s and containerd responds. A bad update that crash-loops before then doesn't roll back automatically. New container starts stay blocked, but already running borrowed containers stay on the GPU and the owner socket is down. Recover by putting the old binary back:

```sh
sudo mv /opt/scav/bin/scav.old /opt/scav/bin/scav
sudo systemctl restart scav-agent
```

On user machines, `scav update` downloads, verifies, smoke-tests, and installs the server's `scav` binary from the server you logged in to. See [deploy/release/README.md](deploy/release/README.md) for replacing the default development release key.

### Leaving and retiring

Stop the agent first, since `scav leave` refuses while it's running, then leave as root:

```sh
systemctl disable --now scav-agent
scav leave
```

Stopping the agent stops k3s while leaving containers alive. `scav leave` kills all borrowed containers via `cgroup.kill` and checks through NVML that no borrowed process remains on a GPU, falling back to cgroups if NVML can't open. It then tells the server to delete the node and expire its tailnet entry, and removes what `scav join` wrote along with k3s's node identity, island CNI leases, and Scavengers' `cni0` bridge. The rest of `/var/lib/rancher/k3s` and k3s's iptables chains stay behind.

If `scav leave` can't reach the server, retire the machine from the portal or CLI:

```sh
scav-server machine retire <machine id> -c config.yml
```

## Running Jobs

### Logging in and submitting

Log in once. The portal URL must be HTTPS except on loopback:

```sh
scav login --server https://scav.example.com:8080
```

Use `--device` on headless machines, `--ca ca.pem` for a private portal CA, and `--kubeconfig` to pick the target file, by default `$KUBECONFIG` or `~/.kube/config`. Login stores tokens in `$XDG_CONFIG_HOME/scav/token.json`, `~/.config/scav/token.json` by default, mode `0600`, and writes a `scav` kubectl context backed by `scav token`.

Submit a single-GPU Job with `scav run` or use `kubectl` directly:

```sh
scav run --class rtx4090-24g ghcr.io/example/train:1 -- python train.py
```

`scav run` flags:

- `--team` team namespace, automatic if you belong to one team
- `--class` GPU class, any class if omitted
- `--cpu`, `--memory` defaults to the chosen class's slot, or the smallest configured slot if no class is given
- `--storage` ephemeral storage limit, `20Gi` by default
- `--uid` container UID, `1000` by default
- `--backoff` `backoffLimit`, `6` by default
- `--name`, `--env K=V`, repeatable
- `--dry-run -o yaml` print the Job without submitting

### Reclaim-safe Jobs

Pods killed by a reclaim or refused by a closed gate get the `scav.dev/Reclaimed` condition. Pods killed during the agent's startup reclaim aren't reported, so those still count against `backoffLimit`. To keep reclaims from burning retries, set `restartPolicy: Never` and this `podFailurePolicy`, and submit to a team namespace. Jobs without `kueue.x-k8s.io/queue-name` go to the team's `default` queue:

```yaml
spec:
  backoffLimit: 6
  podFailurePolicy:
    rules:
      - action: Ignore
        onPodConditions:
          - type: scav.dev/Reclaimed
  template:
    spec:
      restartPolicy: Never
```

### Quota and scheduling

For each configured class, the server creates a Kueue `ResourceFlavor` matching nodes of that class. For each team, it creates a namespace labelled `scav.dev/tenant` and `scav.dev/team`, a `ClusterQueue` in cohort `org`, a `LocalQueue` named `default`, RBAC for `scav:<team>`, `pod-security.kubernetes.io/enforce: restricted`, and tenant NetworkPolicies. Removing a team from `config.yml` leaves its Kubernetes objects in place.

Each `ClusterQueue` gets the sum of `nvidia.com/gpu`, allocatable CPU, and allocatable memory across the team's lending machines. A machine lends when all of these hold:

- Its last agent report is under 15 seconds old.
- It is approved and its install is active.
- Its team and class are in `config.yml`.
- No admin hold is active and its phase is `lending`.
- Its node exists, is Ready, and its Lease was renewed within 40 seconds.

Non-lending nodes get tainted `scav.dev/held=true:NoSchedule`. Dropping quota never evicts running pods. For 15 seconds after server startup, quota stays frozen so restarts don't zero out every team.

### Admission rules

Users reach the cluster at `<advertise_url>/k8s/`. The proxy validates the OIDC ID token and impersonates `oidc:<email>` in groups `scav:<team>`, dropping any client credentials or `Impersonate-*` headers. Team members can manage Jobs, ConfigMaps, and Secrets and read Pods, logs, `exec`, `port-forward`, events, Workloads, and LocalQueues in their team namespaces.

Admission policies apply to user requests, not `system:` identities. `scav-no-bare-pods` rejects bare Pods, `scav-pin-runtime` sets `runtimeClassName: scav`, backed by `k3s.runtime_handler` which defaults to `nvidia`, and `dnsPolicy: Default`, and `scav-job-rules` enforces these rules on Jobs. Every refusal starts with `scav rule <id>:`.

| Rule | Requirement |
| --- | --- |
| `one-pod` | `parallelism` and `completions` unset or `1`, one container, no init containers |
| `one-gpu` | `nvidia.com/gpu` limit is `1`, only `cpu`, `memory`, `ephemeral-storage`, and `nvidia.com/gpu` named |
| `slot` | CPU and memory limits fit one slot of the chosen class, or the smallest class if unpinned, with no pod-level resources or resource claims |
| `limits-equal-requests` | Requests equal limits |
| `ephemeral-storage` | `ephemeral-storage` limit is set, since Kueue doesn't track it in quota |
| `restart-never` | `restartPolicy: Never` |
| `backoff` | `backoffLimit` unset or at least `6` |
| `grace` | `terminationGracePeriodSeconds` at most `30` |
| `reclaim-policy` | First `podFailurePolicy` rule ignores condition `scav.dev/Reclaimed` |
| `no-node-name` | `nodeName` unset |
| `no-scheduler` | `schedulerName` and `priorityClassName` unset |
| `no-scav-tolerations` | No toleration of `scav.dev/` taints or wildcard taint tolerations |
| `no-runtime-class` | `runtimeClassName` unset |
| `no-privilege` | No privileged container |
| `no-host` | No host network, PID, IPC, or `hostPath` volumes |
| `restricted` | Non-root, `allowPrivilegeEscalation: false`, drop `ALL` capabilities, `RuntimeDefault` seccomp, backed up by Pod Security Admission `restricted` |

### Tenant networking

By default, tenant pods can reach DNS and nothing else. Add `tenant.egress_cidrs` in `config.yml` to allow outbound traffic:

```yaml
tenant:
  egress_cidrs:
    - 203.0.113.0/24
```

Tailnet ranges, `100.64.0.0/10` and `fd7a:115c:a1e0::/48`, and the donor host itself are always blocked. Wide ranges like `0.0.0.0/0` still expose the donor's LAN. Because the agent forwards pod DNS through the host's resolvers, names that resolve on the donor, like MagicDNS or corporate VPN DNS, resolve inside tenant pods too.

On donor hosts:

- The agent installs a pod firewall chain in the `mangle` table, ahead of kube-router's `filter` rules, so it needs `iptables-restore` and, when IPv6 is enabled, `ip6tables-restore`. A host with IPv6 disabled while `ip6tables` is installed stays held with reason `podfw`.
- Host `INPUT` rules must accept established traffic for pod probe replies.
- The agent serves pod DNS on the bridge gateway and writes `/run/scav/resolv.conf` for kubelet.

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
| `docs/superpowers/plans` | Implementation plans |

## Licence

[EUPL v1.2](LICENSE).

The name is a joke on a certain superhero franchise. The "(Sc)" stays here and on slides. Everywhere else it's Scavengers.
