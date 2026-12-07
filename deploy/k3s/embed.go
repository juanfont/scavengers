// Package k3s embeds the files scav join installs on a machine: the containerd
// drop-in and the base OCI spec with the Scav hook.
//
// base-spec.json comes from gen-base-spec.sh run against the pinned k3s image,
// rancher/k3s:v1.37.3-k3s1. Regenerate it when the k3s pin moves:
//
//	gen-base-spec.sh base-spec.json docker run --rm --entrypoint ctr rancher/k3s:v1.37.3-k3s1
package k3s

import _ "embed"

// DropIn is the containerd drop-in that points runc and nvidia at the base spec.
//
//go:embed scav-gate.toml
var DropIn []byte

// BaseSpec is containerd's default spec with the Scav createRuntime hook at
// /opt/scav/bin/scav.
//
//go:embed base-spec.json
var BaseSpec []byte
