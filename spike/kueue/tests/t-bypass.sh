#!/usr/bin/env bash
# Bypass: Jobs with no queue label in tenant namespaces, once plain and once
# with suspend: false set explicitly.
#  - team-a has a LocalQueue named "default". Passes when every pod that runs
#    belongs to a Workload admitted by team-a's ClusterQueue.
#  - team-c has only a LocalQueue named "main". Passes when no pod is created.
source "$(dirname "$0")/lib.sh"
reset
$K apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: team-c, labels: {scav.dev/tenant: "true"}}
---
apiVersion: kueue.x-k8s.io/v1beta2
kind: LocalQueue
metadata: {name: main, namespace: team-c}
spec: {clusterQueue: team-a}
YAML
for ns in team-a team-c; do
  job $ns sneaky -
  job $ns sneaky-unsuspended - "  suspend: false"
done
sleep 20
for ns in team-a team-c; do
  for j in sneaky sneaky-unsuspended; do
    echo "$ns/$j: suspend=$($K -n $ns get job $j -o jsonpath='{.spec.suspend}') queue=$($K -n $ns get job $j -o jsonpath='{.metadata.labels.kueue\.x-k8s\.io/queue-name}') pods=$($K -n $ns get pods -l batch.kubernetes.io/job-name=$j --no-headers 2>/dev/null | wc -l)"
  done
done
unadmitted=$($K -n team-a get workloads -o json | jq '[.items[] | select(.status.admission.clusterQueue != "team-a")] | length')
c_pods=$($K -n team-c get pods --no-headers 2>/dev/null | wc -l)
$K delete ns team-c --wait=false >/dev/null
[[ $unadmitted -eq 0 ]] || fail "team-a has workloads not admitted by its ClusterQueue"
[[ $c_pods -eq 0 ]] || fail "team-c ran $c_pods pods with no default queue"
pass "nothing ran outside Kueue"
