# Shared helpers for the gate spike tests. Source it.
set -euo pipefail
N=${NODE:-scav-k3s}
K="docker exec -i $N kubectl"
G="docker exec $N /opt/scav/bin/gatespike"

# Kill the agent by pid only: the hook is the same binary and must not be hit.
agent_stop()  { docker exec "$N" sh -c '[ -f /run/scav/agent.pid ] && kill -9 $(cat /run/scav/agent.pid) 2>/dev/null; rm -f /run/scav/agent.pid; true'; sleep 0.3; }
agent_start() { # extra agent flags as args
  docker exec -d "$N" sh -c "mkdir -p /run/scav; echo \$\$ > /run/scav/agent.pid; exec /opt/scav/bin/gatespike agent $* >> /var/log/scav-agent.log 2>&1"
  timeout 10 sh -c "until docker exec $N /opt/scav/bin/gatespike status >/dev/null 2>&1; do sleep 0.2; done"
}
hook_delay()  { docker exec "$N" sh -c "echo $1 > /run/scav/hook-delay"; }
no_hook_delay() { docker exec "$N" rm -f /run/scav/hook-delay; }
log_mark()    { docker exec "$N" sh -c "echo '=== $* ===' >> /var/log/scav-agent.log"; }
agent_log_since_mark() { docker exec "$N" sh -c "awk '/=== $1 ===/{p=1} p' /var/log/scav-agent.log"; }

# pod NAME RESTARTPOLICY [extra container yaml]
pod() {
  $K -n team-a delete pod "$1" --ignore-not-found --wait >/dev/null
  $K apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: team-a}
spec:
  restartPolicy: $2
  terminationGracePeriodSeconds: 30
  containers:
  - name: main
    image: busybox:1.37
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "trap '' TERM; while true; do sleep 1; done"]
${3:-}
YAML
}

# Running tenant containers on the node, straight from containerd.
running_tenants() {
  docker exec "$N" crictl ps --state running -o json \
    | jq -r '.containers[] | select(.labels["io.kubernetes.pod.namespace"]=="team-a") | .id[0:12] + " " + .metadata.name'
}

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; exit 1; }

now_ns() { docker exec "$N" date +%s%N; }

# Tenant containers that containerd started after the given epoch-ns.
tenant_starts_after() {
  local ids; ids=$(docker exec "$N" crictl ps -a -q --label io.kubernetes.pod.namespace=team-a)
  [[ -z "$ids" ]] && return 0
  docker exec "$N" crictl inspect $ids | python3 -I -c '
import json,sys,datetime
t=int(sys.argv[1])
dec=json.JSONDecoder(); s=sys.stdin.read(); i=0
while i < len(s):
    while i < len(s) and s[i].isspace(): i+=1
    if i>=len(s): break
    o,i=dec.raw_decode(s,i)
    for o in (o if isinstance(o,list) else [o]):
      st=o["status"]; ts=st.get("startedAt","")
      if not ts or ts.startswith("1970") or ts.startswith("0001"): continue
      base,frac=ts.rstrip("Z").split(".") if "." in ts else (ts.rstrip("Z"),"0")
      sec=int(datetime.datetime.fromisoformat(base).replace(tzinfo=datetime.timezone.utc).timestamp())
      ns=sec*10**9+int(frac.ljust(9,"0")[:9])
      if ns>t: print(st["id"][:12], st["metadata"]["name"], ts, st["state"])
' "$1"
}
