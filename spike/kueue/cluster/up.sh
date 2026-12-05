#!/usr/bin/env bash
# Three-node k3s cluster in Docker for the Kueue spike: one server and two
# "GPU" agents with one fake nvidia.com/gpu each, plus Kueue.
# Usage: cluster/up.sh <airgap-images-dir> <kueue-manifests.yaml>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
images=${1:?images dir}; manifests=${2:?kueue manifests}
image=${K3S_IMAGE:-rancher/k3s:v1.37.3-k3s1}
net=scav-kueue; token=scav-kueue-spike
for c in kq-srv kq-gpu1 kq-gpu2; do docker rm -f $c >/dev/null 2>&1 || true; done
docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
common=(--privileged --tmpfs /run --tmpfs /var/run --network $net -v "$images":/var/lib/rancher/k3s/agent/images:ro)
docker run -d --name kq-srv --hostname kq-srv "${common[@]}" -e K3S_TOKEN=$token \
  "$image" server --disable traefik --disable metrics-server >/dev/null
until docker exec kq-srv kubectl get nodes 2>/dev/null | grep -q ' Ready'; do sleep 2; done
for n in kq-gpu1 kq-gpu2; do
  docker run -d --name $n --hostname $n "${common[@]}" \
    -e K3S_URL=https://kq-srv:6443 -e K3S_TOKEN=$token "$image" agent >/dev/null
done
K="docker exec -i kq-srv kubectl"
until [[ $($K get nodes --no-headers 2>/dev/null | grep -c ' Ready') -eq 3 ]]; do sleep 2; done
# System pods stay on the server.
$K taint node kq-srv node-role.kubernetes.io/control-plane=:NoSchedule --overwrite >/dev/null || true
for n in kq-gpu1 kq-gpu2; do
  $K label node $n node-restriction.kubernetes.io/scav-gpu-class=rtx4090-24g --overwrite >/dev/null
  $K patch node $n --subresource=status --type=json \
    -p '[{"op":"add","path":"/status/capacity/nvidia.com~1gpu","value":"1"}]' >/dev/null
done
$K apply --server-side -f - < "$manifests" >/dev/null
$K -n kueue-system rollout status deploy/kueue-controller-manager --timeout=180s
$K get nodes -L node-restriction.kubernetes.io/scav-gpu-class -o custom-columns=NAME:.metadata.name,GPU:.status.allocatable.nvidia\\.com/gpu,CLASS:.metadata.labels.node-restriction\\.kubernetes\\.io/scav-gpu-class
