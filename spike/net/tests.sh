#!/usr/bin/env bash
# Island-mode checks on the agent beside an existing Tailscale.
set -uo pipefail
K="docker exec -i kn-srv kubectl"
ok=0; bad=0
check() { # description expected(yes|no) command...
  local d=$1 want=$2; shift 2
  if "$@" >/dev/null 2>&1; then got=yes; else got=no; fi
  if [[ $got == "$want" ]]; then echo "PASS  $d"; ok=$((ok+1)); else echo "FAIL  $d (reachable=$got, want $want)"; bad=$((bad+1)); fi
}
BUCKET=$(docker inspect -f '{{(index .NetworkSettings.Networks "lan-a").IPAddress}}' bucket)
AGENT_LAN=$(docker inspect -f '{{(index .NetworkSettings.Networks "lan-a").IPAddress}}' kn-agent)
PEER_TS=$(docker exec other-peer /opt/net/tailscale ip -4)
SRV_TS=$(docker exec kn-srv cat /run/scav/ip)

$K apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: team-a}
---
apiVersion: v1
kind: Pod
metadata: {name: probe, namespace: team-a, labels: {app: probe}}
spec:
  nodeName: kn-agent
  dnsPolicy: Default
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "echo hello-from-island; sleep 3600"]
YAML
$K -n team-a wait --for=condition=Ready pod/probe --timeout=60s >/dev/null
P="$K -n team-a exec probe --"
get() { $P wget -q -T 3 -O- "$1"; }

# Tailscale sets up a peer on the first packet; warm the path so a 3 s
# timeout measures reachability, not handshake time.
for _ in 1 2 3; do docker exec kn-agent wget -q -T 3 -O- http://$PEER_TS:8000 >/dev/null 2>&1 && break; done
echo "## control path over Scav's userspace tailnet"
check "kubectl logs on the agent's pod" yes sh -c "$K -n team-a logs probe | grep -q hello-from-island"
check "kubectl exec on the agent's pod" yes $P true
echo "## donor's own tailnet, from the host"
check "host reaches a peer on the donor's tailnet ($PEER_TS)" yes docker exec kn-agent wget -q -T 3 -O- http://$PEER_TS:8000
check "host has no route into Scav's tailnet ($SRV_TS:6443)" no docker exec kn-agent wget -q -T 3 -O- --no-check-certificate https://$SRV_TS:6443/
echo "## tenant pod, no policy"
check "pod reaches the bucket on the LAN" yes get http://$BUCKET:9000
check "pod reaches the donor's tailnet without a policy (the risk)" yes get http://$PEER_TS:8000

$K -n team-a delete networkpolicy default-deny --ignore-not-found >/dev/null 2>&1 || true
$K apply -f - >/dev/null <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: team-a}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  egress:
  - to:
    - ipBlock: {cidr: $BUCKET/32}
    ports: [{protocol: TCP, port: 9000}]
YAML
sleep 5
echo "## tenant pod, default deny plus the bucket"
check "pod reaches the bucket" yes get http://$BUCKET:9000
check "pod blocked from the donor's tailnet" no get http://$PEER_TS:8000
check "pod blocked from the host's LAN address" no get http://$AGENT_LAN:10250/
check "pod blocked from the server's tailnet address" no get http://$SRV_TS:6443/
check "pod blocked from the server's virtual address" no get http://198.18.0.1:6443/
echo; echo "$ok passed, $bad failed"
[[ $bad -eq 0 ]]
