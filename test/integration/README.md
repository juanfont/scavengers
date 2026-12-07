# Integration tests

These run the real `scav` binary on one k3s node in Docker, with the fake
GPU (`--gpu=fake-mirror`), and check acceptance tests 1 to 7 of the agent.
The server tests (`server_test.go`) run `scav-server` and `scav join` on
their own k3s nodes. The controller tests (`controller_test.go`) use the same
nodes, with Kueue, to check quota, taints, holds and reconcile. The admission
tests (`admission_test.go`) log a user in through a fake identity provider and
check the API proxy, scav run, the admission rules and the authorization
webhook on the same nodes. The images come from a local directory when
`SCAV_IT_IMAGES` is set, and from the registries when it is not.

## In CI

`.github/workflows/ci.yml` runs build, vet, unit tests and the frontend on
every push. `.github/workflows/integration.yml` runs the agent, server,
controller and admission suites on pull requests, nightly at 03:17 UTC and on demand. It sets no
`SCAV_IT_IMAGES`, so the nodes pull their images, and it downloads the
stock tailnet binaries with pinned checksums into `SCAV_IT_NETBIN`. On
failure it uploads the container logs. The GPU acceptance tests are not in
CI.

## What you need

- Docker, with privileged containers allowed.
- jq, for `deploy/k3s/gen-base-spec.sh`.
- The image `rancher/k3s:v1.37.3-k3s1` (or set `SCAV_IT_K3S_IMAGE`).
- Optional, for an air-gapped host. An images directory, set in
  `SCAV_IT_IMAGES`. Without it the nodes pull from the registries and
  `busybox:1.37` is pulled into the node. It holds:
  - `k3s-airgap-images-amd64.tar.zst` for the same k3s version, from the
    k3s release page
    (`https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s-airgap-images-amd64.tar.zst`).
  - `busybox.tar`, from `docker pull busybox:1.37 && docker save busybox:1.37 -o busybox.tar`.
  - `kueue.tar`, from `docker pull registry.k8s.io/kueue/kueue:v0.21.0 &&
    docker save registry.k8s.io/kueue/kueue:v0.21.0 -o kueue.tar`.
- For the server tests, the image `busybox:1.37` on the host, and the
  stock `headscale` v0.29.8, `tailscale` and `tailscaled` v1.106.4 binaries
  for the machine's own tailnet, in `SCAV_IT_NETBIN` or in `netbin` inside
  the images directory. Without them the server tests skip. The CI
  workflow shows where to get them.

## Running

```
SCAV_IT_IMAGES=/path/to/images SCAV_IT_NETBIN=/path/to/netbin \
  go test -tags integration -v -timeout 60m ./test/integration/
```

Without Docker the tests skip. The suite takes about 20
to 30 minutes. It builds scav, scav-server and fakeidp with `CGO_ENABLED=0`, since
the k3s image has no libc, starts a node called `scav-it-node` and the
`scav-it-*` containers of the server tests, and removes them at the end. Set
`SCAV_IT_KEEP=1` to keep them for a look around:

```
docker exec scav-it-node cat /var/log/scav-agent.log
docker exec scav-it-node /opt/scav/bin/scav status
```

## How the node is set up

- `deploy/k3s/scav-gate.toml` goes in containerd's drop-in directory and
  points the runc runtime at `/etc/scav/base-spec.json`.
- `deploy/k3s/gen-base-spec.sh` writes that spec from the image's own `ctr`,
  with `scav-hook` as the createRuntime hook.
- The agent runs inside the node with NRI on. Its pid is in
  `/run/scav/agent.pid`; the harness kills it by pid, never by name.
- Between tests the harness resets the agent to lending by removing its
  state file, so no test waits out a 10 minute cooldown.
- `/run/scav/fake-extra` adds processes to the fake GPU, and
  `/run/scav/hook-delay` makes the hook wait after admitting a start.
  Both are test-only.

## The server tests

They run in order on one topology and each needs the ones before it:

- `scav-it-srv` runs `scav-server serve` in managed mode, with
  `k3s.binary` set to the image's `/bin/k3s`. It sets up the host, writes
  the API server's authorization config and starts k3s server, so the
  webhook is in front of Node and RBAC in every suite. k3s's output is in
  `/var/lib/scav-server/k3s.log`. The portal serves HTTPS with a CA the harness makes. Headscale
  serves plain HTTP on 8080 and DERP on 8444 through
  `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`. The server node's own pods use
  a bridge on 10.39.255.0/24, outside the pool the server hands out.
- `scav-it-oidc` runs `fakeidp` (`test/integration/fakeidp`), the identity
  provider of the portal, the proxy and the CLI, at
  `http://scav-it-oidc:9999` on `scav-it-wan`. It approves every device code
  at once for the user set with `/admin/next?email=..&groups=..`, signs ID
  tokens that live two minutes, rotates refresh tokens and counts them at
  `/admin/stats`. It is test-only.
- `scav-it-agent` is the machine. It runs its own kernel `tailscaled` on the
  donor's tailnet, then `scav join --ca /ca.pem` and `scav agent`, which
  starts the k3s agent. It drops every TCP connection to the server except
  the portal and Headscale's ports, so the API server is reached only
  through Scav's tailnet.
  It runs from a copy of the binaries it may write, and the harness starts
  it again when it exits 75, as join's unit does.
- The machines run scav `v0.0.1`. scav-server is `v0.0.2` and serves agents
  a scav `v0.0.2` with `--agent-release`, signed with a key the harness
  makes for the run. The agents check it with `--release-pub`. Both flags
  are test-only. `TestAgentUpdates` runs `machine update` and watches the
  agent start again on it.
- `scav-it-donorhs` and `scav-it-donorpeer` are the donor's own tailnet.
- `keycheck` (`test/integration/keycheck`) lists the key of every
  certificate and private key under a k3s data dir, or of the certificate a
  port serves. `TestNoP256Keys` runs it on both machines, before and after
  it restarts scav-server, which it does by SIGTERM and a new `serve`.
- Kueue runs on `scav-it-srv`, from `deploy/kueue/kueue-v0.21.0.yaml`. The
  harness applies it once scav-server's portal listens, and waits until
  its webhook admits a LocalQueue before any test runs. The server's config has teams `team-a` and `team-b`, for the
  identity provider groups `eng-team-a` and `eng-team-b`, classes
  `rtx4090-24g` and `fake-1g`, and tenant egress to `0.0.0.0/0`, so the
  tailnet is the only range a tenant pod is kept from besides the host.

## The controller tests

They run before the server tests, on the same machine. The first one adds
it to `team-a` with class `fake-1g`, joins it and approves it, and runs the
agent with `--report-interval=1s --cooldown=5s --unreconciled-after=20s`.
The kubelet does not know the fake card, so the harness gives the node one
`nvidia.com/gpu` through a status patch, and again whenever the kubelet
zeroes it on registering. That is a test-only step and it is logged. Each
test starts from the machine lending with no tenants. The first server test
makes the machine leave and checks that leave removed k3s's node identity,
the `cni0` bridge and the island's address leases. The harness removes
nothing itself. Leave keeps `state.json`, and the server tests join the
machine again as a new node.
The donor's Tailscale is recorded before the controller tests join.

## The admission tests

They use the controller tests' machine and run in order. `scav-it-client`
is a user's machine on `scav-it-wan`, from the k3s image, with `kubectl`
and `scav` and the portal's CA. The first test logs `alice@example.org` in
with `scav login --device`. Everything the user does then goes through the
portal's API proxy, since `scav-it-srv` keeps 6443 off the network.

`TestWebhookDownFailsSafe` takes the webhook down with an nftables rule on
`scav-it-srv` that refuses connections to its port. Stopping scav-server
would take its tailnet node too, and with it the machine's only path to the
API server. `TestRetiredNodeRefused` retires the machine and then makes it
leave, so a controller test after it joins the machine afresh.

Logs are in `/var/log/scav-server.log` on the server and
`/var/log/scav-agent.log` on the machine.

## Known limit

When containerd is down, reclaim kills the cgroups of the agent's last
tenant list. The agent refreshes that list every second, and when an
admitted start is seen running, before it counts as settled. A tenant is
on the list about 200 ms after it starts, plus the time to list
containers, plus any refresh already under way (each list is bounded by
2 s). A container started within that window before containerd dies is
not on it. Verification then sees its process on
the card and the reclaim fails closed: the machine is held with
verify-failed instead of handed over.
