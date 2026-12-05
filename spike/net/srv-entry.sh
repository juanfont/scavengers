#!/bin/sh
# k3s server for the island-mode spike. Joins Scav's tailnet in tun mode (the
# server is ours, nothing else runs Tailscale here) and advertises its tailnet
# address so agents reach it only over the tailnet.
set -e
mkdir -p /var/lib/scav-ts /run/scav
/opt/net/tailscaled --state=/var/lib/scav-ts/state --socket=/run/scav/ts.sock --tun=scav0 --port=41642 >/var/log/scav-ts.log 2>&1 &
until /opt/net/tailscale --socket=/run/scav/ts.sock status >/dev/null 2>&1 || /opt/net/tailscale --socket=/run/scav/ts.sock up --login-server=http://hs-scav:8080 --authkey="$SCAV_KEY" --hostname=kn-srv; do sleep 1; done
ip=$(/opt/net/tailscale --socket=/run/scav/ts.sock ip -4)
echo "$ip" > /run/scav/ip
# Agents reach the API server at a fixed virtual address outside every
# tailnet's range, so it can never collide with a donor's own Tailscale.
vip=198.18.0.1
ip link add scav-vip type dummy 2>/dev/null || true
ip addr add $vip/32 dev scav-vip 2>/dev/null || true
ip link set scav-vip up
exec /bin/k3s server --node-ip="$ip" --advertise-address="$vip" --tls-san="$vip" --tls-san="$ip" \
  --flannel-backend=none --disable traefik --disable metrics-server --disable servicelb
