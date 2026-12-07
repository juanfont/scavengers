# (Sc)avengers

Scavengers shares idle GPUs inside an organisation. Machines join one Kubernetes cluster, other teams run standard Jobs on a GPU while its owner isn't using it, and when the owner wants the machine back the borrowed work is killed and the card is theirs again within seconds.

It runs on workstations and servers people already have. An organisation runs one small server, and joining a machine takes one command.

Scavengers is early. What exists today is the agent that runs on each machine, the server, the join flow, the controller that turns lending machines into Kueue quota, and admission, which lets a team's members submit Jobs with `scav login`, kubectl and `scav run`. Nothing here is ready for production.

## The promise

An owner who runs `scav exec -- python train.py` or `scav reclaim` gets their machine back in seconds. The agent shuts a gate so no borrowed container can start, kills every borrowed container on the machine, checks on the GPU that nothing borrowed is left, and only then hands over. All of that is local: it works with the Kubernetes API server down and the kubelet stopped.

A reclaim that can't be verified is reported as failed. It is never reported as a success.

## Who should not use this

Scavengers is for colleagues who already trust each other at work.

- Whoever administers a lending machine is root on it and can see everything that runs there: data, credentials and memory, including GPU memory. Encryption doesn't change that, because a job has to decrypt its data to compute on it.
- Borrowed jobs run in ordinary containers with the NVIDIA driver exposed. There is no sandbox.

If either of those is a problem for your data, don't lend or borrow through Scavengers. A confidential tier for servers with SEV-SNP or TDX and confidential-computing GPUs is a later idea, not a feature.

## Supported combination

One tested combination per release. `scav join` checks for cgroup v2 and this exact k3s version, and refuses otherwise.

| Component | Version |
| --- | --- |
| k3s | v1.37.3+k3s1 (containerd 2.3.7) |
| cgroups | v2 only |
| GPUs | NVIDIA compute cards that don't drive a display |
| Kueue | v0.21.0 |
| NVIDIA device plugin | v0.20.2, applied by the server |
| Headscale | main at v0.29.1-0.20261204150413-9597398856d5, embedded in the server |
| Tailscale | the `tailscale.com` that Headscale pins, v1.105.0-pre.0.20261112091541-a2da5fbcaa53, in the server and the agent |
| Donor's own Tailscale | tested against tailscaled v1.106.4 and Headscale v0.29.8 |

## How the agent works

- Holds are kept on disk and written before they take effect. The gate is open only when there are none. A missing or unreadable state file keeps it shut.
- An OCI `createRuntime` hook asks the agent before any borrowed container starts. If the agent doesn't answer yes, the container doesn't start. An NRI plugin checks again right before the task starts.
- Reclaim is gate, settle, kill, verify. Kill goes through containerd and falls back to `cgroup.kill` when containerd is unreachable. Verify asks NVML which processes hold each card.
- An owner job started without telling Scavengers is noticed within a poll and reclaimed the same way.
- The agent holds no Kubernetes credential.
- Once joined, the agent reports its phase and holds to the server every `--report-interval`, 5 seconds by default, over the tailnet. A report names the pods the agent reclaimed, so the server marks them. The answer carries any admin hold and the pods bound to the node. Reclaim never waits on a report or an answer.
- Losing the server kills nothing. After `--unreconciled-after`, 5 minutes by default, without an answer, the agent reconciles its pods with the first answer that lists them, and kills only containers whose pods are gone. Quota on the server drops after 15 seconds without a report, and that only stops new admissions.

## Installing

Each side is one file. Build both with `just release v0.1.0`, or take them from a GitHub release. Copy `scav-server` to the server host and `scav` to each donor. A release `scav-server` carries k3s, the `scav` agents update to and its signature. A release `scav` carries k3s and the gate hook. Nothing else is installed by hand. See Running the server and Joining a machine.

## Running the server

`scav-server` is the portal, the machine registry and an embedded Headscale. It runs the k3s server on the same host.

Copy `config.example.yml` to `config.yml` and fill it in. The keys that matter:

- `listen_addr`, `advertise_url` and `portal.tls_cert`, `portal.tls_key`. With both portal keys set the portal serves HTTPS. `scav join` speaks only HTTPS, so without them put a TLS proxy in front and point `advertise_url` at it.
- `oidc.*` for sign-in, and `session.authentication_key` and `session.encryption_key`. See Registering the CLI client.
- `tailnet.*` for Headscale. It listens on its own port, `tailnet.listen_addr`, and agents reach it at `tailnet.server_url`. It needs a real TLS certificate, `tailnet.tls_cert` and `tailnet.tls_key`, for that address.
- `data_dir`, `/var/lib/scav-server` by default, holds the k3s the server carries, the authorization files and `k3s.log`.
- `k3s.managed`, `k3s.server_pod_cidr`, `k3s.binary`, `k3s.kubeconfig` and `k3s.api_upstream` say how the server runs and talks to k3s.
- `classes`, `slots` and `teams`, described under Teams and classes.
- `tenant.egress_cidrs`, described under Tenant networking.
- `k3s.runtime_handler` and `k3s.authz_listen`, described under Admission.

Run the server as root:

```
scav-server serve -c config.yml
```

With `k3s.managed`, the default in a release build, it sets up the host as below, writes the authorization files from Admission, starts the k3s it carries with the flags listed in `config.example.yml`, which write its kubeconfig to `k3s.kubeconfig`, and waits up to 3 minutes for the server node to be Ready. Each step can run again at the next start. A host without root, `ip`, `nft`, nf_tables in the kernel or the dummy link type stops serve before anything changes, with `k3s host: <what> missing`. If k3s exits, the server logs it and starts it again after 5 seconds. On shutdown it sends k3s SIGTERM and kills it after 30 seconds. k3s's output goes to `k3s.log` in `data_dir`, and the previous run's to `k3s.log.1`. A build without k3s inside runs `k3s.binary`, which managed mode then needs.

k3s makes P-256 certificates at its very first start. The server replaces them with P-384 ones, and does not revoke the old ones. They were only in use before any machine joined.

The server, not k3s, hands each node its pod range from `10.40.0.0/13`. With `--bind-address=198.18.0.1`, k3s listens on that address and on loopback, and its kubeconfig points at `https://198.18.0.1:6443`.

With `k3s.managed: false`, run k3s yourself with those flags and set up these three things before it starts:

- The API server's virtual address, `198.18.0.1`, on a dummy interface. Every agent reaches the API server at that address through Scav's tailnet.

  ```
  ip link add scav-vip type dummy
  ip addr add 198.18.0.1/32 dev scav-vip
  ip link set scav-vip up
  ```

- A firewall that keeps the API server off the network. Agents reach it only through Scav's tailnet, which ends on this host at `127.0.0.1:6443`. A retired machine keeps valid client certificates, since Kubernetes can't revoke them, so the network must not be a second way in. `--bind-address=198.18.0.1` keeps k3s off the host's other addresses, but Linux takes a packet for any local address on any interface, and kube-proxy forwards the `kubernetes` service's cluster IP to `198.18.0.1:6443` whatever interface it came in on. A neighbour that routes either address through this host would get in. This nftables table drops TCP to 6443 and 6444 unless it comes from this host or from the server node's pods on `cni0`:

  ```
  nft -f - <<'NFT'
  table inet scav-apiserver {
    chain input {
      type filter hook input priority filter; policy accept;
      iifname != { "lo", "cni0" } tcp dport { 6443, 6444 } drop
    }
  }
  NFT
  ```

  Managed mode loads it at every start. By hand, load it at boot, before k3s starts, for example from `/etc/nftables.conf`. It is a table of its own, so k3s and kube-proxy don't touch it, and a drop there holds whatever their chains accept. Port 6444 is kube-apiserver itself on `127.0.0.1`, and kube-proxy turns on `route_localnet`, so it is dropped too. It needs `nft`, which hosts on iptables-nft have too. Use the bridge name from the CNI config below if yours differs. From another machine, `nc -z -w 3 <server> 6443` must fail.

- A CNI config for the server's own node, since flannel is off. Use a bridge with host-local on a range outside `10.40.0.0/13`, so it never overlaps the agents' pool. Managed mode uses `k3s.server_pod_cidr`, `10.39.255.0/24` by default. Managed mode refuses an `/opt/cni/bin` that is anything but this link, since another CNI owns it:

  ```
  mkdir -p /etc/cni/net.d /opt/cni
  ln -sfn /var/lib/rancher/k3s/data/cni /opt/cni/bin
  cat > /etc/cni/net.d/10-island.conflist <<'JSON'
  {"cniVersion":"1.0.0","name":"island","plugins":[
   {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
    "ipam":{"type":"host-local","ranges":[[{"subnet":"10.39.255.0/24"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
   {"type":"portmap","capabilities":{"portMappings":true}}]}
  JSON
  ```

Back up the database and `tailnet.data_dir`, including its `server-tsnet` directory. Both are server state. Agents dial the server at the tailnet address recorded when they joined. If `server-tsnet` is lost, the server's node registers again with a new address and every joined machine has to leave and join again.

`just dev` runs the server and the Vite dev server together. `just build` builds the frontend and the binary.

## The first admin

Sign in once through the portal, then from the server:

```
scav-server make-admin you@example.com -c config.yml
```

`scav-server list-admins` and `scav-server remove-admin` do the rest.

## Teams and classes

`classes` lists the GPU classes a machine may have, such as `rtx4090-24g`. `slots` gives, for each class, the CPU and memory that go with one GPU. `teams` lists the teams that share quota. A team's name is its namespace, so it can't be one that exists already, like `default` or `kube-system`. `group` is the identity provider group of the team's members.

```
classes:
  - rtx4090-24g
slots:
  rtx4090-24g: {cpu: "8", memory: 32Gi}
teams:
  - name: team-a
    group: team-a
```

A machine gets one team at `machine add --team`, or later with:

```
scav-server machine team <machine id> <team> -c config.yml
```

An empty team clears it. A machine with no team, or with a team or class that is not in the config, lends nothing.

The server creates, for each class, a Kueue ResourceFlavor named after it that selects the class's nodes. For each team it creates a Namespace labelled `scav.dev/tenant` and `scav.dev/team`, a ClusterQueue in the cohort `org` and a LocalQueue named `default`. It never deletes any of them, so removing a team from the config leaves its objects in place.

## Registering the CLI client

`scav login` is a public OIDC client, with no secret. Register a second client at the identity provider, next to the portal's, that allows the authorization code flow with PKCE and a redirect to `http://127.0.0.1` on any port, and the device flow if users will use `--device`. Then set:

```
oidc:
  cli_client_id: "<the public client's id>"
  groups_claim: groups
```

`cli_client_id` is required. `groups_claim` names the token claim that lists a user's groups, `groups` by default. A user is in the teams whose `group` appears in it. The proxy accepts only tokens minted for `cli_client_id` by the configured issuer. A token for the portal's client is refused.

## Kueue and the device plugin

The server applies Kueue (`deploy/kueue/kueue-v0.21.0.yaml`) and NVIDIA's device plugin (`deploy/nvidia/device-plugin-v0.20.2.yaml`) at start when `k3s.managed` is set. It pins Kueue to the server node by the `node-role.kubernetes.io/control-plane` label, keeps the device plugin off it and waits for the Kueue webhook. A failed apply stops the server. The server applies both again at every start, so manual edits to them are reverted. See [deploy/kueue/README.md](deploy/kueue/README.md). Its controller config manages Jobs in labelled team namespaces, waits for pods to be ready for 120 seconds and leaves `ephemeral-storage` out of quota, since every Job must limit it and no ClusterQueue covers it.

## Node limits

`node` in the config sets what every joined machine's kubelet is told. `pod_max_pids` is the most processes one pod may run, 4096 by default. `reserve` is the CPU and memory the owner keeps, 2 CPUs and 4Gi by default. The server sends both at enrolment and `scav join` writes them into the k3s agent config as `pod-max-pids` and `system-reserved`. `scav join` refuses an answer with a missing or invalid value. A machine enrolled before this change has no limits until it leaves and joins again.

## Quota

Each ClusterQueue's quota is the sum over the team's lending machines, per class, of `nvidia.com/gpu`, CPU and memory. CPU and memory are the node's allocatable, which already has the owner's reservation taken out. A machine lends only when all of these hold:

- Its last report is under 15 seconds old.
- It is approved and its install is active.
- Its team and class are in the config.
- It is not under an admin hold and its phase is `lending`.
- Its node exists, is Ready and its Lease was renewed in the last 40 seconds.

When one stops being true, the quota drops at the next pass. Lowering quota never evicts anything, so a running pod is killed only by a reclaim. For 15 seconds after the server starts nothing changes and quota stays as it was, so a restart does not drop every team to zero.

The controller taints a node that doesn't lend with `scav.dev/held=true:NoSchedule` and removes the taint when it lends again. The `scav.dev/pending` taint of an unapproved node is separate.

## Jobs

A pod killed by a reclaim, or one whose start is refused because the machine is held, gets the condition `scav.dev/Reclaimed`. A Job that should keep its retry then, instead of counting it against `backoffLimit`, sets:

```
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

`restartPolicy: Never` is required with a `podFailurePolicy`. The Job goes in a team namespace with the label `kueue.x-k8s.io/queue-name: default`. The server marks only pods bound to the node that reported them. Pods killed by the agent's startup reclaim are not reported, so they count against `backoffLimit`.

## Admission

Team members submit Jobs through the server, which proxies the Kubernetes API at `<advertise_url>/k8s/`. The proxy checks the user's ID token and forwards the request to k3s as the user `oidc:<email>` in the groups `scav:<team>`, using its own service account. It never forwards a client's own credentials or `Impersonate-*` headers. A user in no team gets 403 `not in any scav team`.

Managed mode writes the API server's authorization config under `<data_dir>/authz` and passes k3s its flag. With `k3s.managed: false`, before k3s starts, write the config and print the k3s flag that uses it:

```
scav-server k3s authz-config --dir /etc/scav-server/k3s
```

Add the flag it prints, `--kube-apiserver-arg=authorization-config=<dir>/authz.yaml`, to the k3s server's flags. `--listen` sets the address the webhook is expected on and must match `k3s.authz_listen`, `127.0.0.1:7445` by default. The command needs no database and no running server. The config puts two webhooks ahead of Node and RBAC authorization, both served by `scav-server` on `k3s.authz_listen`, loopback only, over plain HTTP. One denies a node of a retired or unknown machine. It has no opinion on any other identity and never looks up the server's own node. The other lets the proxy's service account impersonate only `oidc:` users and `scav:` groups. A store error denies for incarnation nodes only. If the webhook is down, the server's node and admins keep working, but a retired machine's node gets in, so the firewall on the API server stays necessary.

`k3s.runtime_handler` is the containerd handler behind the RuntimeClass `scav`. It is `nvidia` by default.

For each team the controller applies:

- A RoleBinding of the group `scav:<team>` to a ClusterRole that manages Jobs, ConfigMaps and Secrets and reads Pods, Pod logs, `exec`, `port-forward`, events, Kueue workloads and LocalQueues.
- The namespace label `pod-security.kubernetes.io/enforce: restricted`.
- Two NetworkPolicies, see Tenant networking.

It also applies the `scav-proxy` service account in `kube-system`, the ClusterRole that lets it impersonate users and the groups of the configured teams, the RuntimeClass `scav` and these admission policies, which are not applied to `system:` identities, so Kueue and the Job controller are not held to them.

- `scav-job-rules` checks every Job in a tenant namespace on create and update. A refusal starts `scav rule <id>:`.
- `scav-no-bare-pods` refuses a Pod from a user with `scav rule no-bare-pods: submit a Job, not a Pod`.
- `scav-pin-runtime` sets `runtimeClassName: scav` and `dnsPolicy: Default` on every pod in a tenant namespace.

Like Kueue objects, none of this is deleted when a team leaves the config.

## Tenant networking

A tenant pod may reach DNS in the cluster's pod ranges and nothing else, unless `tenant.egress_cidrs` lists it:

```
tenant:
  egress_cidrs:
    - 203.0.113.0/24
```

With none listed a Job has no internet. The tailnet ranges `100.64.0.0/10` and `fd7a:115c:a1e0::/48` are always left out, so a listed range that touches them loses that part. A range wholly inside them is ignored and logged. Ephemeral storage is not part of Kueue quota, so the Job rules only require a limit.

A wide range such as `0.0.0.0/0` also opens the donor's LAN to tenant pods, as only the tailnet ranges and the host itself stay blocked.

Pods use the host's own resolvers through the agent, so a name that resolves on the machine, such as a MagicDNS or VPN name, resolves for tenants too. Whether that should stay is an open question.

On each machine:

- The agent's pod firewall is a chain in the mangle table and needs `iptables-restore`, and `ip6tables-restore` where IPv6 is on. It sits there because kube-router accepts pod traffic first in the filter table.
- A host with IPv6 disabled but `ip6tables` installed stays held, with the reason `podfw`.
- Replies from pods to the host's probes rely on the host's INPUT chain accepting established traffic.
- The agent serves DNS to pods on the bridge gateway and writes `/run/scav/resolv.conf` for kubelet. An existing install picks that up on its next `scav join`.

## Adding a machine

An admin adds a machine in the portal, or from the server:

```
scav-server machine add --owner alice@example.com --class rtx4090-24g --team team-a -c config.yml
```

It prints a one-time join token, valid for 15 minutes. For a new token for a machine that already exists, use New join token on the portal's Machines page, or:

```
scav-server machine token <machine id> -c config.yml
```

An install that joins with the new token replaces the machine's current one.

## Joining a machine

On the machine, as root:

```
echo "$TOKEN" | scav join --server https://scav.example.com:8080
```

Add `--ca ca.pem` when the portal's certificate comes from a private CA. It covers the portal only. The agent's tailnet node checks Headscale's certificate, at `tailnet.server_url`, against the system's roots, so that one must come from a public CA or a CA the system trusts.

A release `scav` carries k3s and the gate hook, `scav-hook`. Join extracts both into `/var/lib/scav/bin/<version>/`, points the base runtime spec at that hook, copies `scav` to `/opt/scav/bin/scav` and installs `/etc/systemd/system/scav-agent.service`. A build without the `release` tag carries neither, so give join `--hook` and `--k3s`, and the agent `--k3s`. `scav version --bundle` lists what a build carries. Build it with cgo so it has NVML.

Join also writes the machine's identity, the containerd drop-in, the island CNI config and the k3s agent config. Then start the agent with `systemctl enable --now scav-agent`. It supervises k3s. While the hook the base runtime spec runs is missing it does not start k3s and holds the machine with the `hook` hold, and it starts k3s once the hook is there. Start it within 10 minutes of `scav join`: that is how long k3s's bootstrap token lasts. If it lapses, run `scav leave`, get a new join token and join again.

The node registers with the `scav.dev/pending` NoSchedule taint and without tenant labels, so no pod runs on it. An admin approves it in the portal, or on the server:

```
scav-server enrolment approve <machine id> -c config.yml
```

After approval the server labels the node and removes the taint, and it can lend.

## Leaving

To take a machine out, stop the agent with `systemctl disable --now scav-agent`, then run `scav leave` as root. Leave refuses while the agent runs.

Stopping the agent stops k3s, but borrowed containers keep running. Leave kills every process in the pods' cgroups with `cgroup.kill`, waits for them to empty, and checks through NVML that nothing borrowed is left on the GPU. When NVML does not open it checks the cgroups only and says so. If it cannot show the borrowed processes gone it fails with `leave failed: borrowed containers still running` and changes nothing.

Then it tells the server, which deletes the node and expires the tailnet node, and removes what join wrote, the unit, `/opt/scav/bin/scav` and `/var/lib/scav/bin` among it. It also removes k3s's node identity, the certificates, keys and kubeconfigs in `/var/lib/rancher/k3s/agent` and `/etc/rancher/node/password`, deletes the `cni0` bridge and removes the island network's address leases in `/var/lib/cni/networks/scav-island`, so the machine can join again as a new node. It deletes `cni0` only when Scav's island CNI config or leases are there, since otherwise the bridge may be another network's, and says so when it keeps it. The rest of `/var/lib/rancher/k3s`, images and containerd's data among it, and k3s's iptables chains stay. Remove them by hand if you won't run k3s again.

Join refuses to start when it finds k3s's node identity files and the machine has not joined. It names the files. `scav join --force-clean` removes them, and Scav's own `cni0` bridge if it is there. If you run k3s yourself on the machine, stop or remove it before you join.

When leave cannot reach the server it says so and goes on. An admin then retires the machine with Retire on the portal's Machines page, or:

```
scav-server machine retire <machine id> -c config.yml
```

Run the agent under systemd with `KillMode=process`. Otherwise restarting `scav` kills k3s's containers.

## Updating

The server carries one `scav`, and it is the version every update goes to. An admin asks a machine to update with the Update button on the Machines page, or:

```
scav-server machine update <machine id> -c config.yml
scav-server machine update --all -c config.yml
```

A server that carries no signed `scav` of its own version refuses both, as there is nothing to update to.

The agent fetches the `scav` on its next report, checks its signature against the release key it was built with, extracts the k3s and hook of that version, and restarts on it with exit code 75. The version it reports is read from the signed binary. The gate stays shut through the restart, and the agent does not update during a reclaim or while a `scav exec` session runs. A bad signature or a partial download leaves the old `scav` running. An agent whose own version is not a release, such as a dev build, ignores every update.

The old `scav` is kept as `scav.old` beside it until the new agent has started k3s and containerd answers. A new agent that crash-loops before that is not rolled back automatically, and the machine is not safe. With the agent down, k3s is down too, but the containerd shims and the borrowed containers keep running on the card. The owner socket is closed, so `scav reclaim` cannot take the card back. Only new container starts are refused. To recover, put the old binary back and restart the unit:

```
sudo mv /opt/scav/bin/scav.old /opt/scav/bin/scav
sudo systemctl restart scav-agent
```

`machine update --all` with a bad build does this to every machine at once. Update one machine first and check it reports the new version before updating the rest.

On any machine, `scav update` replaces the user's own `scav` with the one the server carries, after the same signature check. It checks the new `scav` is for this OS and architecture and runs it before and after it takes the old one's place. If it does not run, the old one is put back. A `scav` whose own version is not a release, such as a dev build, is never updated.

The release key is `deploy/release/release.pub`. It is a development key until the owner replaces it, see `deploy/release/README.md`. Agents and `scav update` accept only a `scav` signed with the private half.

## Running a Job

Log in once. The portal's address must be HTTPS, except on loopback:

```
scav login --server https://scav.example.com:8080
```

Login opens the browser for the authorization code flow. `--device` uses the device flow instead, for a machine with no browser. `--ca ca.pem` adds CAs to trust for the server, and `--kubeconfig` picks the file to write, by default the first of `$KUBECONFIG` or `~/.kube/config`. Login writes the context `scav` there. Its credential is `scav token`, which kubectl runs and which prints the ID token, refreshing it when needed. When the session can't be refreshed it fails with `session expired, run scav login`. Tokens are kept in `$XDG_CONFIG_HOME/scav/token.json`, `~/.config/scav/token.json` by default, with mode 0600.

Then use kubectl as usual, or:

```
scav run --class rtx4090-24g ghcr.io/example/train:1 -- python train.py
```

`scav run` submits a Job for one GPU. The flags are:

- `--team` for the namespace. It is taken from the proxy when you are in one team, and needed when you are in several.
- `--class` for the GPU class. Without it the Job can land on any class.
- `--cpu` and `--memory`, by default the slot of the class, or the smallest of every class when none is given.
- `--storage`, 20Gi by default.
- `--uid`, 1000 by default.
- `--backoff`, 6 by default, the lowest the rules allow.
- `--name` and `--env K=V`, repeatable.
- `--dry-run -o yaml` prints the Job and does not submit it.

A Job you write by hand must pass these rules. Each refusal names its id.

| Rule | Requires |
| --- | --- |
| `one-pod` | `parallelism` and `completions` unset or 1, one container, no init containers |
| `one-gpu` | the `nvidia.com/gpu` limit is exactly 1 and only cpu, memory, ephemeral-storage and GPU are named |
| `slot` | cpu and memory limits fit one slot of the class, or of the smallest class when none is picked, with no pod level resources or resource claims |
| `limits-equal-requests` | requests equal limits |
| `ephemeral-storage` | an `ephemeral-storage` limit |
| `restart-never` | `restartPolicy: Never` |
| `backoff` | `backoffLimit` unset or at least 6 |
| `grace` | `terminationGracePeriodSeconds` at most 30 |
| `reclaim-policy` | the first `podFailurePolicy` rule is an Ignore on the condition `scav.dev/Reclaimed`, as under Jobs |
| `no-node-name` | no `nodeName` |
| `no-scheduler` | no `schedulerName` or `priorityClassName` |
| `no-scav-tolerations` | no toleration of a `scav.dev/` taint and no toleration of every taint |
| `no-runtime-class` | no `runtimeClassName` |
| `no-privilege` | no privileged container |
| `no-host` | no host network, PID or IPC, and no `hostPath` volume |
| `restricted` | non-root, `allowPrivilegeEscalation: false`, capabilities drop ALL, seccomp `RuntimeDefault` |

The `restricted` rule leans on Pod Security Admission for the rest of the restricted profile, which covers `capabilities.add`, `hostPort`, `procMount`, sysctls and volume types.

A Job without the `kueue.x-k8s.io/queue-name` label lands in the team's queue `default`.

## Holding

An admin holds a machine with Hold on the Machines page, or:

```
scav-server machine hold <machine id> --note "disk swap" -c config.yml
scav-server machine release <machine id> -c config.yml
```

A held machine lends nothing. Its quota goes at once and its agent takes it back on its next report, and the owner sees the note. The hold stays across installs until it is released.

To stop every new admission at once, with running pods left alone:

```
scav-server hold --all -c config.yml
scav-server release --all -c config.yml
```

The global hold stops every team queue and is kept in the database, so it outlasts a server restart.

## The Machines page

The page lists each machine with its class, team, owner for admins, state, lending and node. Lending says `lending`, or the reason it doesn't, such as `no team`, `team not configured`, `class not configured`, `not approved`, `admin hold`, `no fresh report`, `no node` or the agent's phase. It also shows the admin's note, the holds its agent reported and the time of its last report.

## Building

```
CGO_ENABLED=1 go build -o scav ./cmd/scav     # with NVML, for real machines
CGO_ENABLED=0 go build -o scav ./cmd/scav     # static, fake GPU only (used by the integration tests)
just release v0.1.0                           # scav and scav-server with k3s inside
```

`just release` needs Node for the portal. With `SCAV_RELEASE_KEY` set it signs scav, so agents accept it. Pushing a `v*` tag does the same in CI and publishes the files. `deploy/release/README.md` says how the owner makes the key and where the secret goes.

## Commands

On a lending machine, as root:

```
scav agent
```

Flags worth knowing are `--report-interval` (5s), `--cooldown` (10m) and `--unreconciled-after` (5m). `scav agent -h` lists the rest.

As the machine's owner (member of the `scav` group):

```
scav status
scav reclaim --wait
scav exec -- python train.py
scav release
scav pause
scav resume
```

As a team member, from any machine:

```
scav login --server https://scav.example.com:8080
scav run IMAGE [-- CMD...]
```

## Tests

```
go test -race ./...
```

The integration suite runs the real binary on k3s in Docker with a fake GPU. It has 7 agent tests, 7 controller tests, 9 server tests and 7 admission tests. They cover reclaim, quota, taints, reclaimed pods, holds, join, approval, leave, re-joining, retirement, login, the proxy, the admission rules and pod networking. The donor tailnet in the harness can take up to about 2 minutes to warm up, which makes some runs flaky. See [test/integration/README.md](test/integration/README.md) for the images it needs.

```
SCAV_IT_IMAGES=/path/to/images go test -tags integration -timeout 60m ./test/integration/
```

## Repository

| Path | What |
| --- | --- |
| `cmd/scav` | the binary: agent, hook, join, leave, login, run and owner commands |
| `cmd/scav-server` | the server binary |
| `internal/agent` | the agent's packages |
| `internal/cli` | owner commands, join, leave, login, token and run |
| `internal/server` | the portal, enrolment, controller, agent API, embedded Headscale and k3s glue |
| `cmd/scav-hook` | the gate hook, a small binary |
| `internal/version` | the one version every binary reports |
| `internal/update` | release signatures and replacing a running scav |
| `internal/extract` | installing carried files with a hash check |
| `internal/k3spki` | k3s's keys on P-384 |
| `deploy/bundle` | what release builds embed, fetched by `just fetch` |
| `deploy/release` | the release public key and the signing tool |
| `deploy/kueue` | Kueue manifest with Scavengers' config |
| `deploy/nvidia` | NVIDIA device plugin manifest |
| `internal/joinproto` | the join and leave protocol |
| `web` | the portal frontend |
| `deploy/k3s` | containerd drop-in and base runtime spec for the gate hook |
| `test/integration` | k3s-in-Docker harness and acceptance tests |
| `spike/` | experiments that settled design risks, with their findings |
| `docs/superpowers/plans` | implementation plans |

## Licence

[EUPL v1.2](LICENSE).

The name is a joke on a certain superhero franchise. The "(Sc)" stays here and on slides. Everywhere else it's Scavengers.
