// Package exempt names the namespaces whose containers are never tenants.
// The OCI hook, the runtime and the NRI plugin all use the same list.
package exempt

// Default returns a new map of the exempt namespaces: the node's system
// namespaces and Scav's own.
func Default() map[string]bool {
	return map[string]bool{
		"kube-system":     true,
		"kube-public":     true,
		"kube-node-lease": true,
		"scav-system":     true,
	}
}
