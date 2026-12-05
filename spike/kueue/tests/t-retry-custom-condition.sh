#!/usr/bin/env bash
# Candidate fix for the retry count: a custom condition type the kubelet does
# not own. The controller sets it on the running pod, then the agent kills.
# Passes when kubelet keeps the condition, the Job's failed count stays 0,
# and a replacement pod runs.
source "$(dirname "$0")/lib.sh"
pfp='  podFailurePolicy:
    rules:
    - action: Ignore
      onPodConditions:
      - type: scav.dev/Reclaimed'
reset; unhold kq-gpu1; unhold kq-gpu2
job team-b r1 default "$pfp" || fail "Job API refused the custom condition type"
until [[ -n "$(pod_node team-b r1)" ]]; do sleep 0.3; done
n=$(pod_node team-b r1); p=$($K -n team-b get pods -l batch.kubernetes.io/job-name=r1 -o jsonpath='{.items[0].metadata.name}')
$K -n team-b patch pod "$p" --subresource=status --type=strategic \
  -p '{"status":{"conditions":[{"type":"scav.dev/Reclaimed","status":"True","reason":"OwnerReclaim","message":"the machine owner reclaimed it"}]}}' >/dev/null
sleep 3
kept=$($K -n team-b get pod "$p" -o json | jq -r '.status.conditions[] | select(.type=="scav.dev/Reclaimed") | .status')
echo "condition after 3 s on a running pod: ${kept:-gone}"
t0=$(now); hold "$n"; kill_on "$n" >/dev/null
newpod() { $K -n team-b get pods -l batch.kubernetes.io/job-name=r1 --field-selector status.phase=Running -o json | jq -r --arg p "$p" '[.items[] | select(.metadata.name != $p) | .metadata.name + " on " + .spec.nodeName][0] // empty'; }
until [[ -n "$(newpod)" ]]; do
  python3 -c "import sys,time; sys.exit(0 if time.time()-float(sys.argv[1])<60 else 1)" $t0 || break
  sleep 0.5
done
echo "replacement $(newpod) after $(since $t0), old pod $($K -n team-b get pod $p -o jsonpath='{.status.phase}') on $n, job $(job_status team-b r1)"
unhold "$n"
[[ "$kept" == "True" ]] || fail "kubelet dropped the condition"
[[ $($K -n team-b get job r1 -o jsonpath='{.status.failed}') == "" || $($K -n team-b get job r1 -o jsonpath='{.status.failed}') == 0 ]] || fail "reclaim still counted"
[[ -n "$(newpod)" ]] || fail "no replacement within 60 s"
pass "reclaim did not use a retry"
