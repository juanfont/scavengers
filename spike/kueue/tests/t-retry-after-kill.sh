#!/usr/bin/env bash
# Same custom condition, patched after the agent's kill, to see whether the
# controller can mark the pod after the fact. Five runs per delay.
source "$(dirname "$0")/lib.sh"
pfp='  podFailurePolicy:
    rules:
    - action: Ignore
      onPodConditions:
      - type: scav.dev/Reclaimed'
for d in 0 1 2; do
  ok=0
  for run in 1 2 3 4 5; do
    reset; unhold kq-gpu1; unhold kq-gpu2
    job team-b r1 default "$pfp"
    until [[ -n "$(pod_node team-b r1)" ]]; do sleep 0.3; done
    n=$(pod_node team-b r1); p=$($K -n team-b get pods -l batch.kubernetes.io/job-name=r1 -o jsonpath='{.items[0].metadata.name}')
    hold "$n"; kill_on "$n" >/dev/null
    sleep "$d"
    $K -n team-b patch pod "$p" --subresource=status --type=strategic \
      -p '{"status":{"conditions":[{"type":"scav.dev/Reclaimed","status":"True","reason":"OwnerReclaim"}]}}' >/dev/null
    sleep 5
    f=$($K -n team-b get job r1 -o jsonpath='{.status.failed}'); [[ -z "$f" || "$f" == 0 ]] && ok=$((ok+1))
    unhold "$n"
  done
  echo "patch ${d}s after kill: $ok/5 reclaims not counted"
done
