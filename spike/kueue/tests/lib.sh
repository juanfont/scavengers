# Helpers for the Kueue spike. Source it.
set -euo pipefail
K="docker exec -i kq-srv kubectl"
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
now() { date +%s.%N; }
since() { python3 -c "import sys; print(f'{float(sys.argv[2])-float(sys.argv[1]):.1f}s')" "$1" "$(now)"; }

# job NS NAME [queue|-] [extra spec yaml at job.spec level]
# One pod, one GPU, a process that ignores SIGTERM, 30 s grace.
job() {
  local ns=$1 name=$2 q=${3:-default} extra=${4:-}
  local qlabel=""; [[ "$q" != "-" ]] && qlabel="labels: {kueue.x-k8s.io/queue-name: $q}"
  $K -n "$ns" delete job "$name" --ignore-not-found --wait >/dev/null
  $K apply -f - >/dev/null <<YAML
apiVersion: batch/v1
kind: Job
metadata: {name: $name, namespace: $ns, $qlabel}
spec:
  backoffLimit: 6
$extra
  template:
    spec:
      restartPolicy: Never
      terminationGracePeriodSeconds: 30
      containers:
      - name: main
        image: busybox:1.37
        imagePullPolicy: IfNotPresent
        command: ["sh", "-c", "trap '' TERM; while true; do sleep 1; done"]
        resources:
          requests: {cpu: 100m, memory: 64Mi, nvidia.com/gpu: "1"}
          limits: {cpu: 100m, memory: 64Mi, nvidia.com/gpu: "1"}
YAML
}
running_pods() { $K get pods -A -l batch.kubernetes.io/job-name --field-selector status.phase=Running -o custom-columns=NS:.metadata.namespace,POD:.metadata.name,NODE:.spec.nodeName --no-headers 2>/dev/null; }
wl() { $K get workloads -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.ownerReferences[0].name,ADMITTED:.status.conditions[?\(@.type==\"Admitted\"\)].status,EVICTED:.status.conditions[?\(@.type==\"Evicted\"\)].reason --no-headers; }
reset() {
  $K delete jobs --all -n team-a --wait >/dev/null; $K delete jobs --all -n team-b --wait >/dev/null
  $K delete pods --all -n team-a --grace-period=0 --force >/dev/null 2>&1 || true
  $K delete pods --all -n team-b --grace-period=0 --force >/dev/null 2>&1 || true
  $K apply -f - < "$(dirname "${BASH_SOURCE[0]}")/../cluster/queues.yaml" >/dev/null
}

# set_gpu_quota CQ N: what the controller does when a card stops lending.
set_gpu_quota() {
  local idx; idx=$($K get clusterqueue "$1" -o json | jq '.spec.resourceGroups[0].flavors[0].resources | map(.name) | index("nvidia.com/gpu")')
  $K patch clusterqueue "$1" --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/resourceGroups/0/flavors/0/resources/$idx/nominalQuota\",\"value\":\"$2\"}]" >/dev/null
}
cq_usage() { $K get clusterqueue "$1" -o json | jq -c '{admitted: .status.admittedWorkloads, pending: .status.pendingWorkloads, gpu_used: ([.status.flavorsUsage[0].resources[] | select(.name=="nvidia.com/gpu") | .total][0]), gpu_borrowed: ([.status.flavorsUsage[0].resources[] | select(.name=="nvidia.com/gpu") | .borrowed][0])}'; }
# kill_on NODE: what the agent does locally on reclaim.
kill_on() { docker exec "$1" sh -c 'ids=$(crictl ps -q --label io.kubernetes.pod.namespace=team-a; crictl ps -q --label io.kubernetes.pod.namespace=team-b); [ -n "$ids" ] && crictl stop -t 0 $ids >/dev/null; echo $ids | wc -w'; }
hold()    { $K taint node "$1" scav.dev/held=owner:NoSchedule --overwrite >/dev/null; }
unhold()  { $K taint node "$1" scav.dev/held- >/dev/null 2>&1 || true; }
pod_node() { $K -n "$1" get pods -l batch.kubernetes.io/job-name="$2" --field-selector status.phase=Running -o json | jq -r '.items[0].spec.nodeName // empty'; }
job_status() { $K -n "$1" get job "$2" -o json | jq -c '{failed: (.status.failed // 0), active: (.status.active // 0), suspend: .spec.suspend}'; }
# reclaim NODE: controller-side hold and quota, agent-side kill.
reclaim() { hold "$1"; set_gpu_quota team-a 1; kill_on "$1" >/dev/null; }
