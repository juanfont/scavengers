package authz

import "sigs.k8s.io/yaml"

// K3sFiles returns the AuthorizationConfiguration for the k3s API server and
// the kubeconfig it uses to reach the webhook at listen. The config names the
// kubeconfig by kubeconfigPath, which must be absolute.
func K3sFiles(listen, kubeconfigPath string) (authzYAML, kubeconfigYAML []byte) {
	webhook := func(name, policy, expr string) map[string]any {
		return map[string]any{
			"type": "Webhook",
			"name": name,
			"webhook": map[string]any{
				"timeout":                    "3s",
				"subjectAccessReviewVersion": "v1",
				"matchConditionSubjectAccessReviewVersion": "v1",
				"failurePolicy":   policy,
				"authorizedTTL":   "30s",
				"unauthorizedTTL": "5s",
				"connectionInfo":  map[string]any{"type": "KubeConfigFile", "kubeConfigFile": kubeconfigPath},
				"matchConditions": []any{map[string]any{"expression": expr}},
			},
		}
	}
	cfg := map[string]any{
		"apiVersion": "apiserver.config.k8s.io/v1",
		"kind":       "AuthorizationConfiguration",
		"authorizers": []any{
			webhook("scav-nodes", "NoOpinion", "'system:nodes' in request.groups"),
			webhook("scav-proxy", "Deny", "request.user == '"+ProxyUser+"'"),
			map[string]any{"type": "Node", "name": "node"},
			map[string]any{"type": "RBAC", "name": "rbac"},
		},
	}
	kc := map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"clusters":        []any{map[string]any{"name": "scav", "cluster": map[string]any{"server": "http://" + listen + "/authorize"}}},
		"users":           []any{map[string]any{"name": "scav", "user": map[string]any{}}},
		"contexts":        []any{map[string]any{"name": "scav", "context": map[string]any{"cluster": "scav", "user": "scav"}}},
		"current-context": "scav",
	}
	// Plain maps of strings always marshal.
	authzYAML, _ = yaml.Marshal(cfg)
	kubeconfigYAML, _ = yaml.Marshal(kc)
	return authzYAML, kubeconfigYAML
}
