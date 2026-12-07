#!/usr/bin/env bash
# Starts the hardware run's server in Docker: scav-hw-srv runs scav-server,
# which runs the k3s it carries, sets up its host and applies Kueue and the
# device plugin. scav-hw-idp is the fake identity provider. The image only
# supplies ip, nft and kubectl. Run from the directory prepare.sh wrote.
# It waits up to 12 minutes, since serve logs "Portal listening" only after
# k3s is Ready and Kueue and the device plugin are applied. down: up.sh down
# The certificate comes from a private CA, so the config sets tailnet.ca_file.
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD addr=$(cat addr)
if [ "${1:-}" = down ]; then
  docker rm -f scav-hw-srv scav-hw-idp >/dev/null 2>&1 || true
  docker volume rm scav-hw-srv >/dev/null 2>&1 || true
  exit 0
fi
docker run -d --name scav-hw-idp -p 9999:9999 -v "$here/bin:/opt/scav/bin:ro" busybox:1.37 \
  /opt/scav/bin/fakeidp -issuer "http://$addr:9999" -listen :9999 -lifetime 1h >/dev/null
docker run -d --name scav-hw-srv --hostname scav-hw-srv --privileged \
  --tmpfs /run --tmpfs /var/run -v scav-hw-srv:/var/lib \
  -p 9443:9443 -p 8443:8443 -p 3478:3478/udp -p 41642:41642/udp \
  -v "$here/bin:/opt/scav/bin:ro" -v "$here/etc/config.yml:/etc/scav-server/config.yml:ro" \
  -v "$here/tls:/etc/scav-server/tls:ro" -v "$here/init.sh:/init.sh:ro" \
  --entrypoint /bin/sh rancher/k3s:v1.37.3-k3s1 /init.sh >/dev/null
for i in $(seq 360); do
  [ $((i % 15)) -eq 0 ] && echo "waiting for scav-server, $((i * 2)) s"
  docker exec scav-hw-srv grep -q 'Portal listening' /var/log/scav-server.log 2>/dev/null && { echo "scav-server ready"; exit 0; }
  sleep 2
done
docker exec scav-hw-srv tail -n 40 /var/log/scav-server.log
exit 1
