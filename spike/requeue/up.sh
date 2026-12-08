#!/usr/bin/env bash
# Three-node k3s cluster in Docker for the requeue spike. $p-srv runs the
# control plane and Kueue from deploy/kueue, $p-gpu1 and $p-gpu2 carry one
# fake nvidia.com/gpu each. Writes the kubeconfig to $out/kubeconfig.
# RQ_PREFIX, default rq, names the containers and network.
# Usage: spike/requeue/up.sh <airgap-images-dir> <out-dir>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
images=${1:?images dir}; out=${2:?out dir}
image=${K3S_IMAGE:-rancher/k3s:v1.37.3-k3s1}
p=${RQ_PREFIX:-rq}
net=scav-requeue-$p; token=scav-requeue-spike
mkdir -p "$out"
for c in $p-srv $p-gpu1 $p-gpu2; do docker rm -f $c >/dev/null 2>&1 || true; done
docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
common=(--privileged --tmpfs /run --tmpfs /var/run --network $net -v "$images":/var/lib/rancher/k3s/agent/images:ro)
docker run -d --name $p-srv --hostname $p-srv "${common[@]}" -e K3S_TOKEN=$token \
  "$image" server --disable traefik --disable metrics-server --tls-san $p-srv >/dev/null
until docker exec $p-srv kubectl get nodes 2>/dev/null | grep -q ' Ready'; do sleep 2; done
for n in $p-gpu1 $p-gpu2; do
  docker run -d --name $n --hostname $n "${common[@]}" \
    -e K3S_URL=https://$p-srv:6443 -e K3S_TOKEN=$token "$image" agent >/dev/null
done
K="docker exec -i $p-srv kubectl"
until [[ $($K get nodes --no-headers 2>/dev/null | grep -c ' Ready') -eq 3 ]]; do sleep 2; done
$K taint node $p-srv node-role.kubernetes.io/control-plane=:NoSchedule --overwrite >/dev/null
for n in $p-gpu1 $p-gpu2; do
  $K label node $n node-restriction.kubernetes.io/scav-gpu-class=fake-1g --overwrite >/dev/null
  $K patch node $n --subresource=status --type=json \
    -p '[{"op":"add","path":"/status/capacity/nvidia.com~1gpu","value":"1"}]' >/dev/null
done
sed 's/imagePullPolicy: Always/imagePullPolicy: IfNotPresent/' "$root/deploy/kueue/kueue-v0.21.0.yaml" |
  $K apply --server-side -f - >/dev/null
$K -n kueue-system rollout status deploy/kueue-controller-manager --timeout=300s
$K apply --server-side -f - < "$here/queues.yaml" >/dev/null
# The test reaches the API server through docker exec and stdiobridge.
(cd "$root" && CGO_ENABLED=0 go build -o "$out/stdiobridge" ./spike/requeue/stdiobridge)
docker cp "$out/stdiobridge" $p-srv:/bin/stdiobridge
docker exec $p-srv cat /etc/rancher/k3s/k3s.yaml > "$out/kubeconfig"
$K get nodes -o custom-columns=NAME:.metadata.name,GPU:.status.allocatable.nvidia\\.com/gpu
