#!/usr/bin/env bash
# Island-mode spike: a k3s server and one agent whose only path to the server
# is Scav's userspace tailscaled, next to the agent's existing Tailscale on
# another tailnet. Usage: up.sh <netbin-dir> <airgap-images-dir>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${1:?dir with headscale tailscale tailscaled}; images=${2:?images dir}
image=${K3S_IMAGE:-rancher/k3s:v1.37.3-k3s1}; token=scav-net-spike
for c in hs-scav hs-other kn-srv kn-agent other-peer bucket; do docker rm -f $c >/dev/null 2>&1 || true; done
for n in scav-hs other-hs lan-a; do docker network inspect $n >/dev/null 2>&1 || docker network create $n >/dev/null; done

hs() { # name network
  docker run -d --name "$1" --hostname "$1" --network "$2" -v "$bin":/opt/net:ro \
    -v "$here/headscale.yaml":/etc/headscale/tmpl.yaml:ro -v "$here/derp.yaml":/etc/headscale/derp.yaml:ro busybox:1.37 sh -c \
    "mkdir -p /var/lib/headscale /var/run/headscale; sed 's|SERVER_URL|http://$1:8080|' /etc/headscale/tmpl.yaml > /etc/hs.yaml; exec /opt/net/headscale -c /etc/hs.yaml serve" >/dev/null
}
hs hs-scav scav-hs; hs hs-other other-hs
key() { # hs user
  until docker exec "$1" /opt/net/headscale -c /etc/hs.yaml users list >/dev/null 2>&1; do sleep 0.5; done
  docker exec "$1" /opt/net/headscale -c /etc/hs.yaml users create "$2" >/dev/null 2>&1 || true
  local id; id=$(docker exec "$1" /opt/net/headscale -c /etc/hs.yaml users list -o json | jq -r --arg u "$2" '.[] | select(.name==$u) | .id')
  docker exec "$1" /opt/net/headscale -c /etc/hs.yaml preauthkeys create --user "$id" --reusable --expiration 2h -o json | jq -r '.key'
}
SCAV_KEY=$(key hs-scav scav); OTHER_KEY=$(key hs-other donor)

common=(--privileged --tmpfs /run --tmpfs /var/run -v "$bin":/opt/net:ro -v "$images":/var/lib/rancher/k3s/agent/images:ro)
docker run -d --name kn-srv --hostname kn-srv "${common[@]}" --network scav-hs -e K3S_TOKEN=$token -e SCAV_KEY="$SCAV_KEY" \
  -v "$here/srv-entry.sh":/entry.sh:ro --entrypoint /bin/sh "$image" /entry.sh >/dev/null
until docker exec kn-srv kubectl get nodes 2>/dev/null | grep -q kn-srv; do sleep 2; done
SRV_TS_IP=$(docker exec kn-srv cat /run/scav/ip)
SRV_DOCKER_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "scav-hs").IPAddress}}' kn-srv)

# A peer on the donor's own tailnet, to prove that tailnet keeps working.
docker run -d --name other-peer --hostname other-peer --privileged --network other-hs -v "$bin":/opt/net:ro busybox:1.37 sh -c \
  "mkdir -p /var/run/tailscale /var/lib/ts; /opt/net/tailscaled --state=/var/lib/ts/state --tun=userspace-networking >/dev/null 2>&1 & until /opt/net/tailscale up --login-server=http://hs-other:8080 --authkey=$OTHER_KEY --hostname=other-peer; do sleep 1; done; mkdir -p /www; echo donor-tailnet-ok > /www/index.html; exec httpd -f -p 8000 -h /www" >/dev/null
# The "bucket" on the agent's own LAN.
docker run -d --name bucket --hostname bucket --network lan-a busybox:1.37 sh -c \
  "mkdir -p /www; echo bucket-ok > /www/index.html; exec httpd -f -p 9000 -h /www" >/dev/null

docker create --name kn-agent --hostname kn-agent "${common[@]}" --network lan-a \
  -e SCAV_KEY="$SCAV_KEY" -e OTHER_KEY="$OTHER_KEY" -e K3S_TOKEN=$token \
  -e SRV_TS_IP="$SRV_TS_IP" -e SRV_DOCKER_IP="$SRV_DOCKER_IP" \
  -v "$here/agent-entry.sh":/entry.sh:ro --entrypoint /bin/sh "$image" /entry.sh >/dev/null
docker network connect scav-hs kn-agent; docker network connect other-hs kn-agent
docker start kn-agent >/dev/null
until docker exec kn-srv kubectl get nodes 2>/dev/null | grep -q kn-agent; do sleep 2; done

# Island CNI: a local bridge on each node, on the podCIDR Kubernetes gave it.
# With flannel off, k3s leaves containerd on /etc/cni/net.d and /opt/cni/bin.
for n in kn-srv kn-agent; do
  cidr=$(docker exec kn-srv kubectl get node $n -o jsonpath='{.spec.podCIDR}')
  docker exec -i $n sh -c 'mkdir -p /etc/cni/net.d /opt/cni; ln -sfn /var/lib/rancher/k3s/data/cni /opt/cni/bin; cat > /etc/cni/net.d/10-island.conflist' <<JSON
{"cniVersion":"1.0.0","name":"island","plugins":[
 {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
  "ipam":{"type":"host-local","ranges":[[{"subnet":"$cidr"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
 {"type":"portmap","capabilities":{"portMappings":true}}]}
JSON
  echo "$n podCIDR $cidr"
done
until [[ $(docker exec kn-srv kubectl get nodes --no-headers | grep -c ' Ready') -eq 2 ]]; do sleep 2; done
docker exec kn-srv kubectl get nodes -o wide
echo "server tailnet IP $SRV_TS_IP, docker IP $SRV_DOCKER_IP (dropped on the agent)"
