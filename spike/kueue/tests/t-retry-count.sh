#!/usr/bin/env bash
# Can a reclaim stop costing a Job retry? The Job ignores failures of pods
# that carry a DisruptionTarget condition. The controller patches that
# condition onto the pod, before the agent's kill or some time after it.
# Passes, per variant, when the Job's failed count stays 0 after the kill.
source "$(dirname "$0")/lib.sh"
pfp='  podFailurePolicy:
    rules:
    - action: Ignore
      onPodConditions:
      - type: DisruptionTarget'
mark() {
  $K -n team-b patch pod "$1" --subresource=status --type=strategic \
    -p '{"status":{"conditions":[{"type":"DisruptionTarget","status":"True","reason":"ScavOwnerReclaim","message":"the machine owner reclaimed it"}]}}' >/dev/null
}
for variant in before 0 1 3; do
  reset; unhold kq-gpu1; unhold kq-gpu2
  job team-b r1 default "$pfp"
  until [[ -n "$(pod_node team-b r1)" ]]; do sleep 0.3; done
  n=$(pod_node team-b r1)
  p=$($K -n team-b get pods -l batch.kubernetes.io/job-name=r1 -o jsonpath='{.items[0].metadata.name}')
  [[ $variant == before ]] && mark "$p"
  hold "$n"; kill_on "$n" >/dev/null
  if [[ $variant != before ]]; then sleep "$variant"; mark "$p" || echo "(patch failed)"; fi
  sleep 8
  echo "patch $variant${variant/before/} kill: job $(job_status team-b r1), pod conditions: $($K -n team-b get pod "$p" -o json | jq -c '[.status.conditions[] | select(.type=="DisruptionTarget") | .reason]')"
  unhold "$n"
done
