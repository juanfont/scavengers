#!/usr/bin/env bash
# Displaced Job. A borrower's pod is killed on a reclaimed node.
#  1. Another card is free: the replacement should run there.
#  2. No card is free: the Workload should be evicted by waitForPodsReady
#     (recoveryTimeout 30 s) and requeued, then readmitted on release.
# Records timings and how many Job retries each reclaim costs.
source "$(dirname "$0")/lib.sh"
echo "## 1: a free card elsewhere"
reset; unhold kq-gpu1; unhold kq-gpu2
job team-b b1
until [[ -n "$(pod_node team-b b1)" ]]; do sleep 0.5; done
n=$(pod_node team-b b1); echo "b1 on $n"
t0=$(now); reclaim "$n"
until [[ -n "$(pod_node team-b b1)" && "$(pod_node team-b b1)" != "$n" ]]; do sleep 0.5; done
echo "replacement running on $(pod_node team-b b1) after $(since $t0), job $(job_status team-b b1)"
unhold "$n"

echo; echo "## 2: no free card"
reset; unhold kq-gpu1; unhold kq-gpu2
job team-b b1; job team-b b2
until [[ $(running_pods | grep -c team-b) -eq 2 ]]; do sleep 0.5; done
t0=$(now); reclaim kq-gpu1
victim=$($K get pods -n team-b -o json | jq -r '[.items[] | select(.spec.nodeName=="kq-gpu1")][0].metadata.labels["batch.kubernetes.io/job-name"]')
echo "victim: $victim"
until $K -n team-b get workloads -o json | jq -e --arg j "$victim" '.items[] | select(.metadata.ownerReferences[0].name==$j) | .status.conditions[]? | select(.type=="Evicted" and .status=="True")' >/dev/null; do
  python3 -c "import sys,time; sys.exit(0 if time.time()-float(sys.argv[1])<150 else 1)" $t0 || { echo "not evicted after 150 s"; break; }
  sleep 1
done
echo "evicted after $(since $t0): $($K -n team-b get workloads -o json | jq -r --arg j "$victim" '.items[] | select(.metadata.ownerReferences[0].name==$j) | [.status.conditions[] | select(.type=="Evicted")][0] | .reason + ": " + .message' | cut -c1-160)"
echo "job $(job_status team-b $victim)"
$K -n team-b get pods -o custom-columns=POD:.metadata.name,PHASE:.status.phase,NODE:.spec.nodeName --no-headers
t1=$(now); unhold kq-gpu1; set_gpu_quota team-a 2
until [[ -n "$(pod_node team-b $victim)" ]]; do sleep 0.5; done
echo "readmitted and running $(since $t1) after release, job $(job_status team-b $victim)"
