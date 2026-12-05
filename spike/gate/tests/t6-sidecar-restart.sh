#!/usr/bin/env bash
# Acceptance test 6: CPU-only sidecars restart during a hold. Covers a plain
# second container and a native sidecar (init container, restartPolicy
# Always). Passes when kubelet's restarts are all refused and containerd
# starts no tenant container after the reclaim, for 20 s.
# Usage: t6-sidecar-restart.sh [--nri]
here=$(dirname "$0"); source "$here/lib.sh"
flags=""; [[ "${1:-}" == "--nri" ]] && flags="--nri /var/run/nri/nri.sock"
agent_stop; agent_start $flags; $G release >/dev/null
$K -n team-a delete pod --all --wait >/dev/null
pod t6 Always "  - name: sidecar
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: [\"sh\", \"-c\", \"while true; do sleep 1; done\"]
  initContainers:
  - name: native-sidecar
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    restartPolicy: Always
    command: [\"sh\", \"-c\", \"while true; do sleep 1; done\"]"
until [[ $(running_tenants | wc -l) -eq 3 ]]; do sleep 0.2; done
echo "running before reclaim:"; running_tenants
out=$($G reclaim | sed '/^wall:/d') || fail "reclaim failed: $out"
t_done=$(now_ns)
echo "$out" | jq -c '{phases,killed}'
sleep 20
late=$(tenant_starts_after $t_done)
refusals=$($K -n team-a get events --field-selector involvedObject.name=t6 -o json \
  | jq '[.items[] | select(.message|test("scav gate"))] | map(.count // 1) | add // 0')
echo "refusals: $refusals"
$K -n team-a get pod t6 -o jsonpath='{range .status.initContainerStatuses[*]}{.name}={.restartCount} {end}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}'; echo
$K -n team-a delete pod t6 --wait=false >/dev/null
[[ -z "$late" ]] || fail "started during hold: $late"
[[ "$refusals" -ge 1 ]] || fail "no restart was attempted, test proves nothing"
pass "test 6 ${flags:+(with NRI)}"
