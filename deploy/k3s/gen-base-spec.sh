#!/usr/bin/env bash
# Writes containerd's default OCI spec with the Scav createRuntime hook added.
# base_runtime_spec replaces containerd's default spec, so generate it from
# the same containerd the node runs.
#
# Usage: gen-base-spec.sh OUTPUT [CTR COMMAND...]
# The ctr command defaults to ctr. For a k3s image, for example:
#   gen-base-spec.sh base-spec.json docker run --rm --entrypoint ctr rancher/k3s:v1.37.3-k3s1
# Needs jq.
set -euo pipefail
out=${1:?usage: gen-base-spec.sh OUTPUT [CTR COMMAND...]}
shift
[[ $# -gt 0 ]] || set -- ctr
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
"$@" oci spec | jq '.hooks = {createRuntime: [{path: "/opt/scav/bin/scav", args: ["scav", "hook"], timeout: 10}]}' > "$tmp"
chmod 0644 "$tmp"
mv "$tmp" "$out"
trap - EXIT
