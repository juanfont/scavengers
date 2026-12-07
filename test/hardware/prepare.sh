#!/usr/bin/env bash
# Writes the server side of the hardware run into a directory: binaries, a
# private CA and certificate for the server's address, scav-server's config
# and up.sh, which starts it all in Docker.
#
# Usage: prepare.sh <server address> <out dir> <bin dir>
# <bin dir> holds scav-server and fakeidp. scav-server is the one file
# `just release` builds, with k3s inside, so the server runs in managed mode
# and installs Kueue and the device plugin itself. Copy <out dir> to the
# server host and run up.sh there. Its user needs Docker, not root. Donors
# get the one scav that `just release` built, copied by hand, then scav join.
# The donor scav and scav-server must come from one `just release` run, so
# they share a version and a signing key, or agents refuse updates.
set -euo pipefail
addr=$1 out=$2 bin=$3
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out/bin" "$out/tls" "$out/etc"
cp "$bin/scav-server" "$bin/fakeidp" "$out/bin/"
cp "$(dirname "$0")/up.sh" "$(dirname "$0")/init.sh" "$out/"

if [ ! -f "$out/tls/ca.pem" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=scav hardware run CA" -keyout "$out/tls/ca.key" -out "$out/tls/ca.pem" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=scav-server" \
    -keyout "$out/tls/server.key" -out "$out/tls/server.csr" 2>/dev/null
  openssl x509 -req -in "$out/tls/server.csr" -CA "$out/tls/ca.pem" -CAkey "$out/tls/ca.key" \
    -CAcreateserial -days 30 -out "$out/tls/server.pem" \
    -extfile <(printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$addr") 2>/dev/null
  chmod 644 "$out/tls/server.key"
fi

cat > "$out/etc/config.yml" <<YAML
listen_addr: "0.0.0.0:9443"
advertise_url: "https://$addr:9443"
classes: [h100-40c]
slots:
  h100-40c: {cpu: "8", memory: 32Gi}
teams:
  - name: team-a
    group: team-a
database:
  path: /var/lib/scav-server/scav.db
session:
  authentication_key: "$(openssl rand -hex 16)"
  encryption_key: "$(openssl rand -hex 16)"
  cookie_name: scav_hw
  cookie_expiry: 8h
oidc:
  issuer: "http://$addr:9999"
  client_id: scav-hw
  client_secret: scav-hw
  cli_client_id: scav-hw-cli
portal:
  tls_cert: /etc/scav-server/tls/server.pem
  tls_key: /etc/scav-server/tls/server.key
tailnet:
  server_url: "https://$addr:8443"
  listen_addr: "0.0.0.0:8443"
  data_dir: /var/lib/scav-server/tailnet
  tls_cert: /etc/scav-server/tls/server.pem
  tls_key: /etc/scav-server/tls/server.key
  ca_file: /etc/scav-server/tls/ca.pem
  stun_addr: "0.0.0.0:3478"
  node_port: 41642
tenant:
  egress_cidrs: []
k3s:
  managed: true
  kubeconfig: /etc/rancher/k3s/k3s.yaml
  api_upstream: "127.0.0.1:6443"
  runtime_handler: nvidia
YAML
echo "$addr" > "$out/addr"
echo "prepared $out for $addr"
