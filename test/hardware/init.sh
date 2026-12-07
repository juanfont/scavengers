#!/bin/sh
# PID 1 of the server container, as the server host section of README.md
# describes: the API server's virtual address, its firewall, the server
# node's own CNI, the authorization config, then k3s.
mkdir -p /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null; done
sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
ip link add scav-vip type dummy
ip addr add 198.18.0.1/32 dev scav-vip
ip link set scav-vip up
nft -f - <<'NFT'
table inet scav-apiserver {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname != { "lo", "cni0" } tcp dport { 6443, 6444 } drop
  }
}
NFT
mkdir -p /etc/cni/net.d /opt/cni
ln -sfn /var/lib/rancher/k3s/data/cni /opt/cni/bin
cat > /etc/cni/net.d/10-island.conflist <<JSON
{"cniVersion":"1.0.0","name":"island","plugins":[
 {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
  "ipam":{"type":"host-local","ranges":[[{"subnet":"10.39.255.0/24"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
 {"type":"portmap","capabilities":{"portMappings":true}}]}
JSON
authz=$(/opt/scav/bin/scav-server k3s authz-config --dir /var/lib/scav-server/authz) || exit 1
/bin/k3s server --flannel-backend=none --advertise-address=198.18.0.1 --tls-san=198.18.0.1 \
  --bind-address=198.18.0.1 --kube-controller-manager-arg=allocate-node-cidrs=false \
  --cluster-cidr=10.40.0.0/13 --disable traefik --disable metrics-server --disable servicelb \
  "$authz" > /var/log/k3s.log 2>&1 &
while :; do sleep 1; done
