package authz

import (
	"fmt"
	"strings"
)

// KubeconfigPlaceholder stands for the kubeconfig's path in the authorization
// config. The k3s API server needs an absolute path, so the caller that knows
// the directory replaces it.
const KubeconfigPlaceholder = "__KUBECONFIG__"

// K3sFiles returns the AuthorizationConfiguration for the k3s API server and
// the kubeconfig it uses to reach the webhook at listen. The config names its
// kubeconfig as KubeconfigPlaceholder.
func K3sFiles(listen string) (authzYAML, kubeconfigYAML []byte) {
	cfg := strings.ReplaceAll(authzConfig, "%KUBECONFIG%", KubeconfigPlaceholder)
	return []byte(cfg), []byte(fmt.Sprintf(kubeconfig, listen))
}

const authzConfig = `apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
- type: Webhook
  name: scav-nodes
  webhook:
    timeout: 3s
    subjectAccessReviewVersion: v1
    matchConditionSubjectAccessReviewVersion: v1
    failurePolicy: NoOpinion
    authorizedTTL: 30s
    unauthorizedTTL: 5s
    connectionInfo:
      type: KubeConfigFile
      kubeConfigFile: %KUBECONFIG%
    matchConditions:
    - expression: "'system:nodes' in request.groups"
- type: Webhook
  name: scav-proxy
  webhook:
    timeout: 3s
    subjectAccessReviewVersion: v1
    matchConditionSubjectAccessReviewVersion: v1
    failurePolicy: Deny
    authorizedTTL: 30s
    unauthorizedTTL: 5s
    connectionInfo:
      type: KubeConfigFile
      kubeConfigFile: %KUBECONFIG%
    matchConditions:
    - expression: "request.user == 'system:serviceaccount:kube-system:scav-proxy'"
- type: Node
  name: node
- type: RBAC
  name: rbac
`

const kubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: scav
  cluster:
    server: http://%s/authorize
users:
- name: scav
contexts:
- name: scav
  context:
    cluster: scav
    user: scav
current-context: scav
`
