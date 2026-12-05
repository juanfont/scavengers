#!/bin/sh
# k3s agent beside an existing Tailscale. tailscaled is the donor's own,
# kernel mode, on another tailnet. Scav joins its own tailnet from Go with
# tsnet, inside fwd, which is the agent's only path to the server.
set -e
mkdir -p /var/lib/other-ts /var/lib/scav-ts /run/scav /var/run/tailscale
/opt/net/tailscaled --state=/var/lib/other-ts/state >/var/log/other-ts.log 2>&1 &
until /opt/net/tailscale up --login-server=http://hs-other:8080 --authkey="$OTHER_KEY" --hostname=kn-agent; do sleep 1; done
# The only path to the server must be the tailnet. Drop TCP to its Docker
# address; UDP stays, since WireGuard runs over it.
iptables -I OUTPUT -d "$SRV_DOCKER_IP" -p tcp -j DROP
# The server's virtual address goes to fwd, a tsnet node on Scav's tailnet.
# Nothing of that tailnet is in the kernel, so the donor's tailscale0 and its
# routes are untouched.
TS_AUTHKEY="$SCAV_KEY" /opt/net/fwd -control http://hs-scav:8080 -dir /var/lib/scav-ts -hostname kn-agent \
  -listen 127.0.0.1:16443 -target "$SRV_TS_IP:6443" >/var/log/scav-fwd.log 2>&1 &
until grep -q forwarding /var/log/scav-fwd.log; do sleep 0.5; done
iptables -t nat -I OUTPUT -d 198.18.0.1 -p tcp --dport 6443 -j DNAT --to-destination 127.0.0.1:16443
exec /bin/k3s agent --server https://198.18.0.1:6443 --token "$K3S_TOKEN"
