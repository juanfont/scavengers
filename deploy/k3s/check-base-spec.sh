#!/usr/bin/env bash
# Fails when deploy/k3s/base-spec.json does not match the spec the pinned k3s
# gives. CI runs it on every push. Needs docker and jq.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/.*K3sVersion = "\(.*\)"/\1/p' deploy/bundle/pins.go)
[[ -n $version ]] || { echo "no K3sVersion in deploy/bundle/pins.go" >&2; exit 1; }
tag=${version/+/-}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
deploy/k3s/gen-base-spec.sh "$tmp" docker run --rm --entrypoint ctr "rancher/k3s:$tag"
if ! diff <(jq -S . deploy/k3s/base-spec.json) <(jq -S . "$tmp"); then
	echo "base-spec.json does not match k3s $version, run: deploy/k3s/gen-base-spec.sh deploy/k3s/base-spec.json docker run --rm --entrypoint ctr rancher/k3s:$tag" >&2
	exit 1
fi
