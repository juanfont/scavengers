#!/usr/bin/env bash
# Starts the hardware run's server in Docker: scav-hw-srv runs k3s and
# scav-server, scav-hw-idp the fake identity provider. Run from the directory
# prepare.sh wrote. down: up.sh down
# The certificate comes from a private CA, so scav-server trusts it through
# SSL_CERT_FILE. Its own tailnet node checks Headscale's certificate.
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD addr=$(cat addr)
if [ "${1:-}" = down ]; then
  docker rm -f scav-hw-srv scav-hw-idp >/dev/null 2>&1 || true
  docker volume rm scav-hw-srv >/dev/null 2>&1 || true
  exit 0
fi
k() { docker exec -i scav-hw-srv kubectl "$@"; }
docker run -d --name scav-hw-idp -p 9999:9999 -v "$here/bin:/opt/scav/bin:ro" busybox:1.37 \
  /opt/scav/bin/fakeidp -issuer "http://$addr:9999" -listen :9999 -lifetime 1h >/dev/null
docker run -d --name scav-hw-srv --hostname scav-hw-srv --privileged \
  --tmpfs /run --tmpfs /var/run -v scav-hw-srv:/var/lib \
  -p 9443:9443 -p 8443:8443 -p 3478:3478/udp -p 41642:41642/udp \
  -v "$here/bin:/opt/scav/bin:ro" -v "$here/etc/config.yml:/etc/scav-server/config.yml:ro" \
  -v "$here/tls:/etc/scav-server/tls:ro" -v "$here/init.sh:/init.sh:ro" \
  --entrypoint /bin/sh rancher/k3s:v1.37.3-k3s1 /init.sh >/dev/null
until k get node scav-hw-srv --no-headers 2>/dev/null | grep -q ' Ready'; do sleep 2; done
echo "k3s ready"
k create namespace team-a >/dev/null 2>&1 || true
k apply --server-side -f - < kueue.yaml >/dev/null
k -n kueue-system patch deployment kueue-controller-manager --type=merge \
  -p '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/hostname":"scav-hw-srv"}}}}}' >/dev/null
k -n kueue-system rollout status deployment/kueue-controller-manager --timeout=5m >/dev/null
echo "kueue ready"
docker exec -d -e SSL_CERT_FILE=/etc/scav-server/tls/ca.pem scav-hw-srv sh -c 'mkdir -p /var/lib/scav-server; exec /opt/scav/bin/scav-server serve -c /etc/scav-server/config.yml >> /var/log/scav-server.log 2>&1'
for _ in $(seq 60); do
  docker exec scav-hw-srv grep -q 'Portal listening' /var/log/scav-server.log 2>/dev/null && { echo "scav-server ready"; exit 0; }
  sleep 2
done
docker exec scav-hw-srv tail -n 40 /var/log/scav-server.log
exit 1
