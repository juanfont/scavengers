#!/usr/bin/env bash
# Starts a single k3s node in Docker with the Scav gate hook wired into
# containerd. Usage: node/up.sh <dir-with-gatespike-binary> [<airgap-images-dir>]
# The images dir holds k3s-airgap-images-*.tar.zst and any test image tarballs;
# use it when containers on the host have no internet access.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${1:?directory holding the gatespike binary}
images=${2:-}
image=${K3S_IMAGE:-rancher/k3s:v1.37.3-k3s1}
docker rm -f scav-k3s >/dev/null 2>&1 || true
docker run -d --name scav-k3s --privileged --tmpfs /run --tmpfs /var/run \
  -v "$bin":/opt/scav/bin:ro \
  -v "$here/base-spec.json":/etc/scav/base-spec.json:ro \
  ${images:+-v "$images":/var/lib/rancher/k3s/agent/images:ro} \
  -v "$here/scav-gate.toml":/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/scav-gate.toml:ro \
  "$image" server --disable traefik --disable metrics-server >/dev/null
until docker exec scav-k3s kubectl get nodes 2>/dev/null | grep -q ' Ready'; do sleep 2; done
docker exec scav-k3s kubectl get nodes
