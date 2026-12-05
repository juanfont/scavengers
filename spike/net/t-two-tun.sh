#!/usr/bin/env bash
# Two tailscaled instances in tun mode on one host: the donor's (tailscale0)
# and Scav's (scav0), on different tailnets. Records what Scav's instance
# does to the donor's routes coming up and going down.
set -uo pipefail
bin=${1:?netbin dir}
SCAV_KEY=$(docker exec hs-scav /opt/net/headscale -c /etc/hs.yaml preauthkeys create --user 1 --reusable --expiration 1h -o json | jq -r .key)
OTHER_KEY=$(docker exec hs-other /opt/net/headscale -c /etc/hs.yaml preauthkeys create --user 1 --reusable --expiration 1h -o json | jq -r .key)
docker rm -f two-tun >/dev/null 2>&1
docker create --name two-tun --hostname two-tun --privileged --network other-hs -v "$bin":/opt/net:ro --entrypoint /bin/sleep rancher/k3s:v1.37.3-k3s1 3600 >/dev/null
docker network connect scav-hs two-tun; docker start two-tun >/dev/null
X="docker exec two-tun"
PEER=$(docker exec other-peer /opt/net/tailscale ip -4)
$X sh -c "mkdir -p /var/run/tailscale /s1 /s2; /opt/net/tailscaled --state=/s1/state >/s1/log 2>&1 &"
$X sh -c "until /opt/net/tailscale up --login-server=http://hs-other:8080 --authkey=$OTHER_KEY --hostname=two-tun; do sleep 1; done" >/dev/null
probe() { for _ in 1 2 3; do $X wget -q -T 3 -O- http://$PEER:8000 >/dev/null 2>&1 && { echo yes; return; }; done; echo no; }
echo "donor tailnet, alone:            $(probe)"
echo "  table 52: $($X ip route show table 52 | tr '\n' ';')"
$X sh -c "/opt/net/tailscaled --state=/s2/state --socket=/s2/sock --tun=scav0 --port=41642 >/s2/log 2>&1 &"
$X sh -c "until /opt/net/tailscale --socket=/s2/sock up --login-server=http://hs-scav:8080 --authkey=$SCAV_KEY --hostname=two-tun; do sleep 1; done" >/dev/null
echo "scav0 up, its address: $($X /opt/net/tailscale --socket=/s2/sock ip -4), donor address: $($X /opt/net/tailscale ip -4)"
echo "donor tailnet, with scav0 up:    $(probe)"
echo "  table 52: $($X ip route show table 52 | tr '\n' ';')"
echo "  ip rules: $($X ip rule | grep -c 'lookup 52') rules pointing at table 52"
$X /opt/net/tailscale --socket=/s2/sock down
sleep 2
echo "donor tailnet, after scav0 down: $(probe)"
echo "  table 52: $($X ip route show table 52 | tr '\n' ';')"
echo "  ip rules: $($X ip rule | grep -c 'lookup 52') rules pointing at table 52"
echo "  scav0 log: $($X sh -c 'grep -iE "error|fail|conflict|exist" /s2/log | head -3' | cut -c1-200)"
docker rm -f two-tun >/dev/null
