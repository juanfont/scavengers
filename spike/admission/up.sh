#!/usr/bin/env bash
# Two-node k3s in Docker for the admission spike. The server runs with a
# structured authorization config whose first authorizer is scavspike's
# webhook. Usage: ./up.sh <airgap-images-dir> <scavspike-binary>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
images=${1:?images dir}; bin=${2:?scavspike binary}
image=${K3S_IMAGE:-rancher/k3s:v1.37.3-k3s1}
net=scav-adm; token=scav-adm-spike
[ -f "$here/etc/proxy.key" ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=adm-srv -addext "subjectAltName=DNS:adm-srv,DNS:localhost" \
  -keyout "$here/etc/proxy.key" -out "$here/etc/proxy.crt" 2>/dev/null
for c in adm-srv adm-agent; do docker rm -f $c >/dev/null 2>&1 || true; done
docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
common=(--privileged --tmpfs /run --tmpfs /var/run --network $net -v "$images":/var/lib/rancher/k3s/agent/images:ro)
docker run -d --name adm-srv --hostname adm-srv "${common[@]}" -e K3S_TOKEN=$token \
  -v "$here/etc":/etc/scav -v "$bin":/usr/local/bin/scavspike:ro \
  "$image" server --disable traefik --disable metrics-server \
  --kube-apiserver-arg=authorization-config=/etc/scav/authz.yaml >/dev/null
for i in $(seq 90); do docker exec adm-srv kubectl get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 2; done
docker exec adm-srv kubectl get nodes
