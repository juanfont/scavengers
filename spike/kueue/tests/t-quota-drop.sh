#!/usr/bin/env bash
# Quota below usage. Records what Kueue does when a team's nominal GPU quota
# drops below what is running, without killing anything first.
#  1. team-a runs 2 Jobs on its 2 cards, quota drops to 1.
#  2. team-b borrows both of team-a's cards, team-a's quota drops to 1.
# Design wants: running workloads untouched, nothing new admitted past quota.
source "$(dirname "$0")/lib.sh"
echo "## 1: own usage above own quota"
reset; unhold kq-gpu1
job team-a a1; job team-a a2
until [[ $(running_pods | grep -c team-a) -eq 2 ]]; do sleep 0.5; done
set_gpu_quota team-a 1
sleep 30
echo "after 30 s: team-a $(cq_usage team-a)"; wl
job team-a a3
sleep 15
echo "a3 after 15 s: $(wl | grep a3)"
running_pods
echo; echo "## 2: borrower above the cohort's capacity"
reset
job team-b b1; job team-b b2
until [[ $(running_pods | grep -c team-b) -eq 2 ]]; do sleep 0.5; done
set_gpu_quota team-a 1
sleep 30
echo "after 30 s: team-b $(cq_usage team-b) team-a $(cq_usage team-a)"; wl
job team-a a1
t0=$(now)
until $K -n team-a get pods -l batch.kubernetes.io/job-name=a1 --field-selector status.phase=Running --no-headers 2>/dev/null | grep -q .; do
  python3 -c "import sys,time; sys.exit(0 if time.time()-float(sys.argv[1])<90 else 1)" $t0 || { echo "a1 not running after 90 s"; break; }
  sleep 0.5
done
echo "a1 (team-a, quota 1, cohort full of team-b) state after $(since $t0):"; wl; running_pods
