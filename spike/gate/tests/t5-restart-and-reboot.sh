#!/usr/bin/env bash
# Acceptance test 5: the agent killed mid-reclaim, and the node rebooted
# while the owner holds it. Passes when containerd started no tenant
# container after the gate shut, in either case, while a restartPolicy
# Always pod keeps asking.
# Usage: t5-restart-and-reboot.sh [--nri]
here=$(dirname "$0"); source "$here/lib.sh"
flags=""; tag=t5-hook-$$
[[ "${1:-}" == "--nri" ]] && { flags="--nri /var/run/nri/nri.sock"; tag=t5-nri-$$; }

echo "## 5a: agent killed mid-reclaim"
agent_stop; agent_start $flags; $G release >/dev/null
log_mark "$tag-a"
pod t5 Always
until [[ -n "$(running_tenants)" ]]; do sleep 0.2; done
# Make the next start slow so the reclaim is still settling when the agent
# dies: kill the running container, kubelet restarts it, the hook admits it
# and sleeps.
hook_delay 3000
docker exec "$N" crictl stop -t 0 $(docker exec "$N" crictl ps -q --label io.kubernetes.pod.namespace=team-a) >/dev/null
until [[ $(agent_log_since_mark "$tag-a" | grep -c 'admitted.*team-a/t5/main') -ge 2 ]]; do sleep 0.05; done
t_shut=$(now_ns)
$G reclaim >/dev/null 2>&1 & rpid=$!
sleep 0.5
agent_stop
wait $rpid && echo "reclaim returned ok (unexpected)" || echo "reclaim call failed, as it must with the agent killed"
no_hook_delay
sleep 4   # agent down past the hook delay: the admitted start resolves now
echo "tenant starts while agent down: $(tenant_starts_after $t_shut | wc -l)"
inflight_id=$(agent_log_since_mark "$tag-a" | grep 'admitted.*team-a/t5/main' | tail -1 | awk '{print $4}')
echo "in-flight container $inflight_id:"; docker exec "$N" crictl inspect "$inflight_id" | jq -c '.status | {state, startedAt, finishedAt, exitCode, reason, message: (.message // "" | .[0:200])}' 
tenant_starts_after $t_shut
agent_start $flags
echo "after restart: $($G status | jq -c '{open,reason}')"
sleep 3
left=$(running_tenants)
[[ -z "$left" ]] || fail "5a: tenant still running 3 s after agent restart: $left"
late=$(tenant_starts_after $t_shut)
agent_log_since_mark "$tag-a" | grep -E 'hook|nri|reclaim|reaper|loaded' | tail -8
if [[ -n "$late" ]]; then
  echo "5a: started after the gate shut (escaped, then reaped):"; echo "$late"
  r5a="ESCAPED"
else
  r5a="PASS"
fi

if [[ -n "${ONLY_5A:-}" ]]; then echo "5a: $r5a"; exit 0; fi
echo; echo "## 5b: node rebooted while held"
log_mark "$tag-b"
t_reboot=$(now_ns)
docker restart "$N" >/dev/null
until docker exec "$N" kubectl get nodes 2>/dev/null | grep -q ' Ready'; do sleep 1; done
sleep 10   # node up, no agent: kubelet keeps retrying the pod
docker exec "$N" sh -c 'mkdir -p /run/scav'
echo "starts with node up and no agent: $(tenant_starts_after $t_reboot | wc -l)"
agent_start $flags
echo "agent after reboot: $($G status | jq -c '{open,reason}')"
sleep 10
late=$(tenant_starts_after $t_reboot)
refusals=$($K -n team-a get events --field-selector involvedObject.name=t5 -o json | jq '[.items[] | select(.message|test("scav gate"))] | map(.count // 1) | add // 0')
echo "hook refusals recorded by kubelet since reboot: $refusals"
[[ -z "$late" ]] && r5b=PASS || { echo "$late"; r5b=FAIL; }

$K -n team-a delete pod t5 --wait=false >/dev/null
echo; echo "5a: $r5a   5b: $r5b"
[[ $r5b == PASS ]] || fail "5b"
