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

One tested combination per release. `scav join` checks for cgroup v2 and this exact k3s version, and refuses otherwise.

| Component | Version |
| --- | --- |
| k3s | v1.37.3+k3s1 (containerd 2.3.7) |
| cgroups | v2 only |
| GPUs | NVIDIA compute cards that don't drive a display |
| Kueue | v0.21.0 (for the controller, not yet built) |
| Headscale | main at v0.29.1-0.20261204150413-9597398856d5, embedded in the server |
| Tailscale | the `tailscale.com` that Headscale pins, v1.105.0-pre.0.20261112091541-a2da5fbcaa53, in the server and the agent |
| Donor's own Tailscale | tested against tailscaled v1.106.4 and Headscale v0.29.8 |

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

Run k3s with the flags listed in `config.example.yml`. The server, not k3s, hands each node its pod range from `10.40.0.0/13`. With `--bind-address=198.18.0.1`, k3s listens on that address and on loopback, and its kubeconfig points at `https://198.18.0.1:6443`.

The server host needs three more things before k3s starts:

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

  Load it at boot, before k3s starts, for example from `/etc/nftables.conf`. It is a table of its own, so k3s and kube-proxy don't touch it, and a drop there holds whatever their chains accept. Port 6444 is kube-apiserver itself on `127.0.0.1`, and kube-proxy turns on `route_localnet`, so it is dropped too. It needs `nft`, which hosts on iptables-nft have too. Use the bridge name from the CNI config below if yours differs. From another machine, `nc -z -w 3 <server> 6443` must fail.

- A CNI config for the server's own node, since flannel is off. Use a bridge with host-local on a range outside `10.40.0.0/13`, so it never overlaps the agents' pool. The tests use `10.39.255.0/24`:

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

Add `--ca ca.pem` when the portal's certificate comes from a private CA. It covers the portal only. The agent's tailnet node checks Headscale's certificate, at `tailnet.server_url`, against the system's roots, so that one must come from a public CA or a CA the system trusts. `scav` must be installed at `/opt/scav/bin/scav`, because the base runtime spec points the gate hook there. Build it with cgo so it has NVML.

Join writes the machine's identity, the containerd drop-in, the base runtime spec, the island CNI config and the k3s agent config. Then start the agent with `scav agent`, which supervises k3s. Start it within 10 minutes of `scav join`: that is how long k3s's bootstrap token lasts. If it lapses, run `scav leave`, get a new join token and join again.

The node registers with the `scav.dev/pending` NoSchedule taint and without tenant labels, so no pod runs on it. An admin approves it in the portal, or on the server:

```
scav-server enrolment approve <machine id> -c config.yml
```

After approval the server labels the node and removes the taint, and it can lend.

## Leaving

To take a machine out, stop the agent, then run `scav leave` as root. Leave refuses while the agent runs.

Stopping the agent stops k3s, but borrowed containers keep running. Leave kills every process in the pods' cgroups with `cgroup.kill`, waits for them to empty, and checks through NVML that nothing borrowed is left on the GPU. When NVML does not open it checks the cgroups only and says so. If it cannot show the borrowed processes gone it fails with `leave failed: borrowed containers still running` and changes nothing.

Then it tells the server, which deletes the node and expires the tailnet node, and removes what join wrote. It also removes k3s's node identity, the certificates, keys and kubeconfigs in `/var/lib/rancher/k3s/agent` and `/etc/rancher/node/password`, deletes the `cni0` bridge and removes the island network's address leases in `/var/lib/cni/networks/scav-island`, so the machine can join again as a new node. It deletes `cni0` only when Scav's island CNI config or leases are there, since otherwise the bridge may be another network's, and says so when it keeps it. The rest of `/var/lib/rancher/k3s`, images and containerd's data among it, and k3s's iptables chains stay. Remove them by hand if you won't run k3s again.

Join refuses to start when it finds k3s's node identity and the machine has not joined, as after a manual k3s install. `scav join --force-clean` removes the identity and the bridge first.

When leave cannot reach the server it says so and goes on. An admin then retires the machine with Retire on the portal's Machines page, or:

```
scav-server machine retire <machine id> -c config.yml
```

Run the agent under systemd with `KillMode=process`. Otherwise restarting `scav` kills k3s's containers.

## Holding

An admin holds a machine with Hold on the Machines page, or:

```
scav-server machine hold <machine id> --note "disk swap" -c config.yml
scav-server machine release <machine id> -c config.yml
```

A held machine lends nothing. Its agent takes it back on its next report, and the owner sees the note. The hold stays across installs until it is released.

To stop every new admission at once, with running pods left alone:

```
scav-server hold --all -c config.yml
scav-server release --all -c config.yml
```

The global hold is kept in the database, so it outlasts a server restart.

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

The integration suite runs the real binary on k3s in Docker with a fake GPU. It covers acceptance tests 1 to 7 of the agent and the server tests: join, approval, reclaim, leave and retirement. See [test/integration/README.md](test/integration/README.md) for the images it needs.

```
SCAV_IT_IMAGES=/path/to/images go test -tags integration -timeout 60m ./test/integration/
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
