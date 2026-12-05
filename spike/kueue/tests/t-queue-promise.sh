#!/usr/bin/env bash
# Queue promise: team-b (lends nothing) borrows both of team-a's cards, then
# team-a submits one Job. Borrowers ignore SIGTERM and have 30 s of grace.
# Passes when team-a's pod is running within 60 s of submission.
source "$(dirname "$0")/lib.sh"
reset
job team-b borrow-1; job team-b borrow-2
until [[ $(running_pods | grep -c team-b) -eq 2 ]]; do sleep 0.5; done
echo "team-b running on both cards:"; running_pods
t0=$(now)
job team-a mine
until $K -n team-a get pods -l batch.kubernetes.io/job-name=mine --field-selector status.phase=Running --no-headers 2>/dev/null | grep -q .; do sleep 0.5; done
took=$(since $t0)
echo "team-a running after $took"; running_pods; wl
$K get events -n team-b --field-selector reason=Preempted -o custom-columns=MSG:.message --no-headers | head -2 | cut -c1-200
python3 -c "import sys; sys.exit(0 if float(sys.argv[1].rstrip('s'))<60 else 1)" "$took" || fail "took $took"
pass "owner's team back on a card in $took"
