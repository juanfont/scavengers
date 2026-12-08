#!/usr/bin/env bash
# Sets Kueue's waitForPodsReady on one spike cluster and restarts Kueue.
# Usage: spike/requeue/kueue-config.sh <prefix> <timeout> <recoveryTimeout> <backoffBaseSeconds> <backoffMaxSeconds>
set -euo pipefail
p=${1:?prefix}; timeout=${2:?}; recovery=${3:?}; base=${4:?}; max=${5:?}
K="docker exec -i $p-srv kubectl"
$K -n kueue-system get cm kueue-manager-config -o jsonpath='{.data.controller_manager_config\.yaml}' |
  sed -e "s/^  timeout: .*/  timeout: $timeout/" -e "s/^  recoveryTimeout: .*/  recoveryTimeout: $recovery/" \
      -e "s/backoffBaseSeconds: .*/backoffBaseSeconds: $base/" -e "s/backoffMaxSeconds: .*/backoffMaxSeconds: $max/" | docker exec -i $p-srv sh -c 'cat > /tmp/kueue.yaml'
$K -n kueue-system create cm kueue-manager-config --from-file=controller_manager_config.yaml=/tmp/kueue.yaml --dry-run=client -o yaml |
  $K apply -f - >/dev/null
$K -n kueue-system rollout restart deploy/kueue-controller-manager >/dev/null
$K -n kueue-system rollout status deploy/kueue-controller-manager --timeout=300s
$K -n kueue-system get cm kueue-manager-config -o jsonpath='{.data.controller_manager_config\.yaml}' | grep -A6 waitForPodsReady
