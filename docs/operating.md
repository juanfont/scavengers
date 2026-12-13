# Operating Scavengers

## The server

`scav-server` runs the portal, the machine registry, the embedded Headscale tailnet, the Kubernetes API proxy, the authorization webhook and the quota controller. It also runs the k3s server on the same host.

### Configuration

Copy [config.example.yml](../config.example.yml) to `config.yml`. The parts that need thought:

- `listen_addr`, `advertise_url`, `portal.tls_cert` and `portal.tls_key`. `scav join` only speaks HTTPS, so either give the portal a certificate or put a TLS proxy in front and point `advertise_url` at it.
- `oidc.*` and `session.*`. Besides the portal's own OIDC client you need a second, public one for `scav login`, with no secret, authorization code with PKCE redirecting to `http://127.0.0.1` on any port, and device flow if anyone will use `--device`. Put its ID in `oidc.cli_client_id`. The API proxy accepts only tokens issued to that client. `oidc.groups_claim` defaults to `groups`.
- `tailnet.*`. Embedded Headscale gets its own port and a real TLS certificate in `tailnet.tls_cert` and `tailnet.tls_key`. With a private CA, set `tailnet.ca_file` so the server's own tailnet node trusts it.
- `classes`, `slots` and `teams`. `classes` lists the GPU classes, like `rtx4090-24g`. `slots` gives the CPU and memory that come with one GPU of each class. `teams` maps a team, which is also its namespace, to an identity provider group. A team can't be called `default`, `kube-system` or anything else that already exists.
- `node.pod_max_pids`, default `4096`, and `node.reserve`, default 2 CPUs and `4Gi`. Both go to each donor at enrolment and end up in its k3s config as `pod-max-pids` and `system-reserved`, so the owner's share never shows up as quota.
- `tenant.egress_cidrs`. Empty by default, which means tenant pods reach DNS and nothing else.
- `data_dir`, default `/var/lib/scav-server`, and `k3s.*`.

Back up the SQLite database and `tailnet.data_dir`, `server-tsnet` included. Agents dial the server's tailnet address. Lose `server-tsnet` and the server comes back with a new address, and every machine has to leave and join again.

### Running it

As root:

```sh
scav-server serve -c config.yml
```

With `k3s.managed: true`, the default in release builds, the server sets up the host itself: the dummy interface for the API address, the nftables firewall, the bridge CNI and the authorization webhook config. Then it starts k3s with the flags in [config.example.yml](../config.example.yml), waits up to 3 minutes for the node to be Ready, swaps k3s's P-256 certificates for P-384 ones and applies [Kueue](../deploy/kueue/README.md) and the NVIDIA device plugin. Kueue is pinned to the server node and the device plugin stays off it. Both manifests are applied again on every start.

Managed mode needs root, `ip`, `nft`, `nf_tables` and dummy links in the kernel. It won't touch an `/opt/cni/bin` that isn't already a symlink to `/var/lib/rancher/k3s/data/cni`. If k3s exits it is restarted after 5 s. Its log is `<data_dir>/k3s.log`, the previous run's is `k3s.log.1`. A dev build has no k3s inside and needs `k3s.binary`.

After your first portal login, make yourself admin:

```sh
scav-server make-admin you@example.com -c config.yml
```

`scav-server list-admins` and `scav-server remove-admin` do the obvious.

### Running k3s yourself

With `k3s.managed: false`, start k3s with the flags from [config.example.yml](../config.example.yml) and set up four things first. Donor pod ranges come out of `10.40.0.0/13`, and k3s binds to `198.18.0.1:6443` and loopback.

The API address, on a dummy interface. Agents reach `198.18.0.1:6443` through the tailnet.

```sh
ip link add scav-vip type dummy
ip addr add 198.18.0.1/32 dev scav-vip
ip link set scav-vip up
```

A firewall on 6443 and 6444. Kubernetes can't revoke a retired node's client certificate, so the API must answer only on loopback, to local `cni0` pods and to the tailnet forwarder. Load this at boot before k3s, change `cni0` if your bridge is called something else, and check that `nc -z -w 3 <server> 6443` fails from another host.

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

A CNI config for the server node, with a range outside `10.40.0.0/13`. Flannel is off. Managed mode uses `k3s.server_pod_cidr`, default `10.39.255.0/24`.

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

The authorization webhook config, ahead of the Node and RBAC authorizers:

```sh
scav-server k3s authz-config --dir /etc/scav-server/k3s
```

Pass k3s the `--kube-apiserver-arg=authorization-config=<dir>/authz.yaml` it prints. Use `--listen` if `k3s.authz_listen` isn't `127.0.0.1:7445`. The webhook refuses retired and unknown machine nodes, and lets the proxy's service account impersonate only `oidc:` users and `scav:` groups. If it's down, admins and the server node keep working and the firewall still keeps retired nodes out.

## Machines

### Adding one

From the portal's Machines page, or:

```sh
scav-server machine add --owner alice@example.com --class rtx4090-24g --team team-a -c config.yml
```

That prints a join token good for 15 minutes.

```sh
scav-server machine token <machine id> -c config.yml        # a fresh token
scav-server machine team <machine id> <team> -c config.yml  # set a team, "" clears it
```

A machine without a team, or whose team or class isn't in `config.yml`, doesn't lend.

On the machine, as root:

```sh
echo "$TOKEN" | scav join --server https://scav.example.com:8080
systemctl enable --now scav-agent
```

Start the agent within 10 minutes of joining, before k3s's bootstrap token expires. Add `--ca ca.pem` if the portal uses a private CA. Headscale's certificate is always checked against the system roots. Leftovers from an earlier install make `join` refuse, and `--force-clean` removes them along with Scavengers' `cni0` bridge. A dev build also needs `--k3s` and `--hook`.

`scav join` unpacks k3s and `scav-hook` into `/var/lib/scav/bin/<version>/`, installs `/opt/scav/bin/scav`, and writes the containerd drop-in, the base runtime spec, the CNI config, the k3s agent config and `/etc/systemd/system/scav-agent.service`. That unit has `KillMode=process` and must keep it, or restarting the agent kills the borrowed containers. If the hook binary goes missing the agent holds the machine with reason `hook` and doesn't start k3s.

New nodes arrive tainted `scav.dev/pending:NoSchedule`. Approving labels the node and drops the taint:

```sh
scav-server enrolment approve <machine id> -c config.yml
```

The Machines page shows each machine's class, team, node, last report, holds, admin note and whether it's lending, and if not, why. Admins also see the owner.

### The owner's commands

Members of the `scav` group run these on their own machine:

```sh
scav status                  # phase, holds, starts in flight
scav reclaim --wait          # take it back, wait for the GPU check
scav exec -- python train.py # take it back, run, release on exit
scav release                 # lending resumes after the cooldown
scav pause                   # stop lending until resume
scav resume
```

`scav agent -h` lists the agent's flags. The ones worth knowing are `--report-interval`, default `5s`, `--cooldown`, default `10m`, and `--unreconciled-after`, default `5m`.

### Admin holds

Holding a machine drops its quota at once, reclaims it on its next report and shows your note to the owner. Holding everything stops new admissions across the cluster and kills nothing.

```sh
scav-server machine hold <machine id> --note "disk swap" -c config.yml
scav-server machine release <machine id> -c config.yml
scav-server hold --all -c config.yml
scav-server release --all -c config.yml
```

Both live in the database and survive restarts. While everything is held, the Machines page in the portal says so to every user.

### Updating

`scav-server` carries exactly one signed `scav`, the one built with it. Update one machine, check it reports the new version, then the rest:

```sh
scav-server machine update <machine id> -c config.yml
scav-server machine update --all -c config.yml
```

On its next report the agent downloads the new `scav`, checks its ML-DSA-87 signature against `deploy/release/release.pub`, unpacks the new k3s and hook, and restarts with exit code 75. It never updates during a reclaim or while a `scav exec` session is open. Dev builds never update.

The old binary stays at `/opt/scav/bin/scav.old` until the new agent has started k3s and containerd answers. There's no automatic rollback. A build that crash-loops before that point leaves new starts blocked, the borrowed containers already running still running, and the owner socket down. Put the old one back by hand:

```sh
sudo mv /opt/scav/bin/scav.old /opt/scav/bin/scav
sudo systemctl restart scav-agent
```

Users update their CLI with `scav update`, which fetches the server's `scav`, checks it, runs it once and installs it. Before the first real release, replace the development key, see [deploy/release/README.md](../deploy/release/README.md).

### Leaving and retiring

Stop the agent first, `scav leave` refuses while it runs:

```sh
systemctl disable --now scav-agent
scav leave
```

Stopping the agent stops k3s but leaves its containers running, on purpose. `scav leave` kills every borrowed container through `cgroup.kill` and checks with NVML that the GPU is clear, or the cgroups if NVML won't open. Then it tells the server to delete the node and expire its tailnet entry, and removes what `scav join` wrote, k3s's node identity, the CNI leases and the `cni0` bridge. Images and containerd state under `/var/lib/rancher/k3s` stay, and so do k3s's iptables chains.

If `scav leave` can't reach the server, retire the machine from the portal or with:

```sh
scav-server machine retire <machine id> -c config.yml
```

## Jobs

### Logging in

```sh
scav login --server https://scav.example.com:8080
```

HTTPS is required except on loopback. `--device` is for machines without a browser, `--ca ca.pem` for a private portal CA, `--kubeconfig` picks the file, defaulting to `$KUBECONFIG` or `~/.kube/config`. Tokens go in `$XDG_CONFIG_HOME/scav/token.json`, mode `0600`, and kubectl gets a `scav` context that calls `scav token`.

### scav run

```sh
scav run --class rtx4090-24g ghcr.io/example/train:1 -- python train.py
```

| Flag | Default |
| --- | --- |
| `--team` | your team, if you have only one |
| `--class` | any class |
| `--cpu`, `--memory` | one slot of the class, or the smallest slot without `--class` |
| `--storage` | `20Gi` |
| `--uid` | `1000` |
| `--backoff` | `6` |
| `--name`, `--env K=V` | |
| `--dry-run -o yaml` | prints the Job and submits nothing |

kubectl works too, through the same proxy.

### Jobs that survive a reclaim

When a reclaim kills a pod, or a shut gate refuses it, the server takes the pod off the Job's books and gives it the `scav.dev/Reclaimed` condition. Then it switches the Job's Kueue Workload off and on again, so the Job goes back in the queue straight away. A reclaim doesn't use a retry and doesn't add to the Job's backoff, however many times it happens. If the API server is unreachable when the agent reports, the failure policy below still keeps the retry when the mark arrives in time. Pods killed by the reclaim an agent does at startup aren't reported, so those still count.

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

Submit to a team namespace. The label `kueue.x-k8s.io/queue-name: default` is added if you leave it out.

### Restarts and checkpoints

A reclaim kills your pod at once, with no SIGTERM and no grace period. Whatever the pod did since its last checkpoint is lost, and the next pod may run on another machine. Scavengers doesn't save or restore anything for you. Write Jobs that can restart at any moment:

- Checkpoint to storage outside the pod, object storage or a shared volume, every few minutes. The pod's own disk goes with it.
- Write each checkpoint under a new name and make it count only once complete, for example with a manifest written last. A pod killed mid-write must not leave a half checkpoint that looks finished.
- Never overwrite or delete the checkpoint you'd restart from.
- On start, resume from the newest complete checkpoint, by training step, not by file time.
- Make anything else the Job does, like uploads or notifications, safe to repeat. The pod name or UID, passed in through the downward API, tells attempts apart.

### Quota

For each class the server creates a Kueue `ResourceFlavor` matching that class's nodes. For each team it creates a namespace labelled `scav.dev/tenant` and `scav.dev/team`, a `ClusterQueue` in cohort `org`, a `LocalQueue` called `default`, RBAC for `scav:<team>`, the `restricted` pod security level and the tenant NetworkPolicies. Dropping a team from `config.yml` leaves its objects behind, and its queue stops admitting.

A team's `ClusterQueue` gets the GPUs, allocatable CPU and allocatable memory of its machines that are lending. Lending means all of these:

- a report less than 15 s old
- approved, with an active install
- team and class present in `config.yml`
- no admin hold, agent phase `lending`
- node `Ready`, Lease renewed in the last 40 s

Nodes that aren't lending get `scav.dev/held=true:NoSchedule`. Lowering quota never evicts anything. For 15 s after the server starts, quota is frozen, so a restart doesn't drop every team to zero.

### Admission rules

Users reach the cluster at `<advertise_url>/k8s/`. The proxy checks the OIDC ID token, throws away any credentials or `Impersonate-*` headers the client sent, and impersonates `oidc:<email>` in groups `scav:<team>`. Team members can manage Jobs, ConfigMaps and Secrets, and read Pods, logs, events, Workloads and LocalQueues, with `exec` and `port-forward`, in their team's namespaces.

The policies apply to users, never to `system:` identities. `scav-no-bare-pods` refuses bare Pods. `scav-pin-runtime` sets `runtimeClassName: scav`, backed by `k3s.runtime_handler`, default `nvidia`, and `dnsPolicy: Default`. `scav-job-rules` checks every Job, and a refusal starts with `scav rule <id>:`.

`k3s.runtime_handler` must be `runc` or `nvidia`, the two runtimes the Scav drop-in gives the hook. Every few seconds the agent asks containerd whether both run the Scav base spec. If either doesn't, or its answer can't be read, it holds the machine with reason `runtime`. While containerd doesn't answer, as during an agent restart, the agent changes no hold, so borrowed containers keep running.

| Rule | Requires |
| --- | --- |
| `one-pod` | `parallelism` and `completions` unset or `1`, one container, no init containers |
| `one-gpu` | `nvidia.com/gpu` limit of `1`, and no resources other than `cpu`, `memory`, `ephemeral-storage` and `nvidia.com/gpu` |
| `slot` | CPU and memory fit one slot of the chosen class, or the smallest without one. No pod-level resources or resource claims |
| `limits-equal-requests` | requests equal limits |
| `ephemeral-storage` | an `ephemeral-storage` limit, since Kueue doesn't track it |
| `restart-never` | `restartPolicy: Never` |
| `backoff` | `backoffLimit` unset or at least `6` |
| `grace` | `terminationGracePeriodSeconds` at most `30` |
| `reclaim-policy` | the first `podFailurePolicy` rule ignores `scav.dev/Reclaimed` |
| `no-node-name` | `nodeName` unset |
| `no-scheduler` | `schedulerName` and `priorityClassName` unset |
| `no-scav-tolerations` | no toleration for `scav.dev/` taints, no wildcard toleration |
| `no-runtime-class` | `runtimeClassName` unset |
| `no-privilege` | no privileged container |
| `no-host` | no host network, PID or IPC, no `hostPath` |
| `restricted` | non-root, `allowPrivilegeEscalation: false`, drop `ALL`, `RuntimeDefault` seccomp, on top of the `restricted` pod security level |

### Tenant networking

Tenant pods reach DNS and nothing else until you open ranges:

```yaml
tenant:
  egress_cidrs:
    - 203.0.113.0/24
```

Tailnet ranges, `100.64.0.0/10` and `fd7a:115c:a1e0::/48`, and the donor host itself stay closed whatever you put there. `0.0.0.0/0` opens the donor's LAN. Pod DNS goes through the host's resolvers, so names the donor can resolve, MagicDNS or a corporate VPN's, resolve inside tenant pods too.

On donors, the agent keeps a pod firewall chain in the `mangle` table, ahead of kube-router's `filter` rules. It needs `iptables-restore`, and `ip6tables-restore` when IPv6 is on. A host with IPv6 disabled but `ip6tables` installed stays held with reason `podfw`. Host `INPUT` rules have to accept established traffic, or probe replies to pods get dropped. The agent serves pod DNS on the bridge gateway and writes `/run/scav/resolv.conf` for the kubelet.
