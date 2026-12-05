# Integration tests

These run the real `scav` binary on one k3s node in Docker, with the fake
GPU (`--gpu=fake-mirror`), and check acceptance tests 1 to 7 of the agent.
The node runs air-gapped, so the images come from a local directory.

## What you need

- Docker, with privileged containers allowed.
- jq, for `deploy/k3s/gen-base-spec.sh`.
- The image `rancher/k3s:v1.37.3-k3s1` (or set `SCAV_IT_K3S_IMAGE`).
- An images directory with:
  - `k3s-airgap-images-amd64.tar.zst` for the same k3s version, from the
    k3s release page
    (`https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s-airgap-images-amd64.tar.zst`).
  - `busybox.tar`, from `docker pull busybox:1.37 && docker save busybox:1.37 -o busybox.tar`.

## Running

```
SCAV_IT_IMAGES=/path/to/images go test -tags integration -v -timeout 40m ./test/integration/
```

Without `SCAV_IT_IMAGES` or Docker the tests skip. The suite takes about 10
to 15 minutes. It builds scav with `CGO_ENABLED=0`, since the k3s image has
no libc, starts a node called `scav-it-node` and removes it at the end. Set
`SCAV_IT_KEEP=1` to keep the node for a look around:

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
