#!/usr/bin/env bash
# Reclaim latency against a running borrower, RUNS times (default 100).
# Prints the agent's reclaim total and the CLI's wall time per run, then
# percentiles. Containers only; NVML verification is not part of this.
here=$(dirname "$0"); source "$here/lib.sh"
runs=${RUNS:-100}; flags=""; [[ "${1:-}" == "--nri" ]] && flags="--nri /var/run/nri/nri.sock"
agent_stop; agent_start $flags
out=$(mktemp)
for i in $(seq "$runs"); do
  $G release >/dev/null
  pod lat Never
  until [[ -n "$(running_tenants)" ]]; do sleep 0.1; done
  r=$($G reclaim) || fail "run $i: $r"
  total=$(echo "$r" | sed '/^wall:/d' | jq -r .phases.total)
  wall=$(echo "$r" | sed -n 's/^wall: //p')
  [[ -z "$(running_tenants)" ]] || fail "run $i: tenant left running"
  echo "$total $wall" >> "$out"
done
python3 -I - "$out" <<'PY'
import sys,re
def ms(s):
    m=re.fullmatch(r'([\d.]+)(ms|s|µs)',s); v=float(m[1]); return v*{'ms':1,'s':1000,'µs':0.001}[m[2]]
rows=[l.split() for l in open(sys.argv[1])]
for name,col in (("agent total",0),("cli wall",1)):
    v=sorted(ms(r[col]) for r in rows); n=len(v)
    print(f"{name}: n={n} p50={v[n//2]:.0f}ms p95={v[int(n*.95)-1]:.0f}ms max={v[-1]:.0f}ms")
PY
