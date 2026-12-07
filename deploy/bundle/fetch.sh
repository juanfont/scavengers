#!/usr/bin/env bash
# Download k3s for amd64 into deploy/bundle and check it against the pin.
set -euo pipefail

dir=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n 's/^[[:space:]]*K3sVersion[[:space:]]*= "\(.*\)"/\1/p' "$dir/pins.go")
want=$(sed -n 's/^[[:space:]]*K3sSHA256[[:space:]]*= "\(.*\)"/\1/p' "$dir/pins.go")
[ -n "$version" ] && [ -n "$want" ] || { echo "no k3s pin in pins.go" >&2; exit 1; }

if [ -f "$dir/k3s" ] && [ "$(sha256sum "$dir/k3s" | cut -d' ' -f1)" = "$want" ]; then
	echo "k3s $version already here"
	exit 0
fi

tmp=$(mktemp "$dir/k3s.XXXXXX")
trap 'rm -f "$tmp"' EXIT
curl -fsSL -o "$tmp" "https://github.com/k3s-io/k3s/releases/download/${version//+/%2B}/k3s"
got=$(sha256sum "$tmp" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
	echo "k3s $version sha256 $got, pin $want" >&2
	exit 1
fi
chmod 0755 "$tmp"
mv "$tmp" "$dir/k3s"
trap - EXIT
echo "k3s $version fetched"
