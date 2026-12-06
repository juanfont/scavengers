# Integration tests

These run the real `scav` binary on one k3s node in Docker, with the fake
GPU (`--gpu=fake-mirror`), and check acceptance tests 1 to 7 of the agent.
The server tests (`server_test.go`) run `scav-server` and `scav join` on
their own k3s nodes. The controller tests (`controller_test.go`) use the same
nodes, with Kueue, to check quota, taints, holds and reconcile. The images come from a local directory when
`SCAV_IT_IMAGES` is set, and from the registries when it is not.

## In CI

`.github/workflows/ci.yml` runs build, vet, unit tests and the frontend on
every push. `.github/workflows/integration.yml` runs the agent, server and
controller suites on pull requests, nightly at 03:17 UTC and on demand. It sets no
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

Without Docker the tests skip. The suite takes about 15
to 20 minutes. It builds scav and scav-server with `CGO_ENABLED=0`, since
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
  with `scav hook` as the createRuntime hook.
- The agent runs inside the node with NRI on. Its pid is in
  `/run/scav/agent.pid`; the harness kills it by pid, never by name, since
  the hook is the same binary.
- Between tests the harness resets the agent to lending by removing its
  state file, so no test waits out a 10 minute cooldown.
- `/run/scav/fake-extra` adds processes to the fake GPU, and
  `/run/scav/hook-delay` makes the hook wait after admitting a start.
  Both are test-only.

## The server tests

They run in order on one topology and each needs the ones before it:

- `scav-it-srv` runs k3s server with the plan's flags and `scav-server
  serve`. The portal serves HTTPS with a CA the harness makes. Headscale
  serves plain HTTP on 8080 and DERP on 8444 through
  `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`. The server node's own pods use
  a bridge on 10.39.255.0/24, outside the pool the server hands out.
- `scav-it-oidc` serves the OIDC discovery document the portal needs to
  start, inside the server's network namespace.
- `scav-it-agent` is the machine. It runs its own kernel `tailscaled` on the
  donor's tailnet, then `scav join --ca /ca.pem` and `scav agent`, which
  starts the k3s agent. It drops every TCP connection to the server except
  the portal and Headscale's ports, so the API server is reached only
  through Scav's tailnet.
- `scav-it-donorhs` and `scav-it-donorpeer` are the donor's own tailnet.
- Kueue runs on `scav-it-srv`, from `deploy/kueue/kueue-v0.21.0.yaml`. The
  harness waits until its webhook admits a LocalQueue before scav-server
  starts. The server's config has teams `team-a` and `team-b` and classes
  `rtx4090-24g` and `fake-1g`.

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
