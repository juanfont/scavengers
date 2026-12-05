#!/usr/bin/env bash
# Acceptance test 4: a container start held just after the hook admitted it,
# then a reclaim. Passes when that container is not running once reclaim
# returns, and no tenant container is running at all.
# Usage: t4-start-in-window.sh [--nri]
here=$(dirname "$0"); source "$here/lib.sh"
flags=""; tag=t4-hook-$$
[[ "${1:-}" == "--nri" ]] && { flags="--nri /var/run/nri/nri.sock"; tag=t4-nri-$$; }
agent_stop; agent_start $flags
$G release >/dev/null
log_mark "$tag"
hook_delay 5000
pod t4 Never
# Wait for the hook to admit the start, then reclaim inside its 5 s sleep.
until agent_log_since_mark "$tag" | grep -q 'admitted.*team-a/t4/main'; do sleep 0.1; done
out=$($G reclaim) || { echo "$out"; fail "reclaim reported failure"; }
echo "$out" | sed "/^wall:/d" | jq -c '{phases,killed}'
no_hook_delay
left=$(running_tenants)
[[ -z "$left" ]] || fail "tenant containers running after reclaim: $left"
sleep 6  # past the hook delay: nothing may come up late either
left=$(running_tenants)
[[ -z "$left" ]] || fail "tenant container came up after reclaim returned: $left"
echo "--- pod: $($K -n team-a get pod t4 -o jsonpath='{.status.containerStatuses[0].state}')"
agent_log_since_mark "$tag" | grep -E 'hook|nri|reclaim|reaper' || true
pass "test 4 ${flags:+(with NRI)}"
