// Package deploy embeds the manifests scav-server applies to its k3s, and the
// release signing key.
package deploy

import _ "embed"

// Kueue is the Kueue v0.21.0 manifest with Scavengers' controller config.
//
//go:embed kueue/kueue-v0.21.0.yaml
var Kueue []byte

// DevicePlugin is NVIDIA's k8s-device-plugin v0.20.2 DaemonSet.
//
//go:embed nvidia/device-plugin-v0.20.2.yaml
var DevicePlugin []byte

// ReleasePub is the public key release builds are signed with, ML-DSA-87,
// base64. Every build carries it.
//
//go:embed release/release.pub
var ReleasePub []byte
