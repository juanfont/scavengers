package controller

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/juanfont/scavengers/internal/server/enrol"

	"github.com/juanfont/scavengers/internal/server/types"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	rbacAPI        = "rbac.authorization.k8s.io/v1"
	tenantRole     = "scav-tenant"
	impersonator   = "scav-impersonate"
	proxyBinding   = "scav-proxy-impersonate"
	proxyName      = "scav-proxy"
	proxyNamespace = "kube-system"
	runtimeClass   = "scav"
)

var (
	clusterRoleGVR        = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}
	clusterRoleBindingGVR = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}
	roleBindingGVR        = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}
	serviceAccountGVR     = schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}
	runtimeClassGVR       = schema.GroupVersionResource{Group: "node.k8s.io", Version: "v1", Resource: "runtimeclasses"}
	networkPolicyGVR      = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
)

// gvrs maps the kinds TenancyObjects and PolicyObjects make to their resources.
var gvrs = map[string]schema.GroupVersionResource{
	"ClusterRole":        clusterRoleGVR,
	"ClusterRoleBinding": clusterRoleBindingGVR,
	"RoleBinding":        roleBindingGVR,
	"ServiceAccount":     serviceAccountGVR,
	"RuntimeClass":       runtimeClassGVR,
	"NetworkPolicy":      networkPolicyGVR,

	"ValidatingAdmissionPolicy":        validatingPolicyGVR,
	"ValidatingAdmissionPolicyBinding": validatingPolicyBindingGVR,
	"MutatingAdmissionPolicy":          mutatingPolicyGVR,
	"MutatingAdmissionPolicyBinding":   mutatingPolicyBindingGVR,
}

func strs(s ...string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func rule(groups, resources, verbs []string) any {
	return map[string]any{
		"apiGroups": strs(groups...),
		"resources": strs(resources...),
		"verbs":     strs(verbs...),
	}
}

// TenancyGroup is the group the proxy impersonates for members of a team.
func TenancyGroup(team string) string { return "scav:" + team }

// TenancyObjects builds what tenants and the proxy need besides Kueue's own
// objects. cluster is applied before the namespaces and namespaced after them.
// A removed team's bindings and policies stay, like its namespace, but its
// group drops out of the impersonation role.
func TenancyObjects(teams []types.Team, runtimeHandler string, egress []netip.Prefix) (cluster, namespaced []*unstructured.Unstructured) {
	groups := make([]string, 0, len(teams))
	for _, t := range teams {
		groups = append(groups, TenancyGroup(t.Name))
	}
	slices.Sort(groups)

	impersonateRules := []any{rule([]string{""}, []string{"users"}, []string{"impersonate"})}
	// An empty resourceNames list means every name, so with no teams there
	// is no rule on groups at all.
	if len(groups) > 0 {
		impersonateRules = append(impersonateRules, map[string]any{
			"apiGroups":     strs(""),
			"resources":     strs("groups"),
			"verbs":         strs("impersonate"),
			"resourceNames": strs(groups...),
		})
	}

	all := []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
	cluster = append(cluster,
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": rbacAPI,
			"kind":       "ClusterRole",
			"metadata":   meta(tenantRole, ""),
			"rules": []any{
				rule([]string{"batch"}, []string{"jobs"}, all),
				rule([]string{""}, []string{"pods"}, []string{"get", "list", "watch", "delete"}),
				rule([]string{""}, []string{"pods/log"}, []string{"get"}),
				rule([]string{""}, []string{"pods/exec"}, []string{"create", "get"}),
				rule([]string{""}, []string{"pods/portforward"}, []string{"create", "get"}),
				rule([]string{""}, []string{"events"}, []string{"get", "list", "watch"}),
				rule([]string{""}, []string{"configmaps", "secrets"}, all),
				rule([]string{"kueue.x-k8s.io"}, []string{"workloads", "localqueues"}, []string{"get", "list", "watch"}),
			},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ServiceAccount",
			"metadata":   meta(proxyName, proxyNamespace),
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": rbacAPI,
			"kind":       "ClusterRole",
			"metadata":   meta(impersonator, ""),
			"rules":      impersonateRules,
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": rbacAPI,
			"kind":       "ClusterRoleBinding",
			"metadata":   meta(proxyBinding, ""),
			"roleRef":    map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": impersonator},
			"subjects": []any{map[string]any{
				"kind": "ServiceAccount", "name": proxyName, "namespace": proxyNamespace,
			}},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "node.k8s.io/v1",
			"kind":       "RuntimeClass",
			"metadata":   meta(runtimeClass, ""),
			"handler":    runtimeHandler,
		}},
	)

	for _, t := range teams {
		namespaced = append(namespaced,
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": rbacAPI,
				"kind":       "RoleBinding",
				"metadata":   meta(tenantRole, t.Name),
				"roleRef":    map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": tenantRole},
				"subjects": []any{map[string]any{
					"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": TenancyGroup(t.Name),
				}},
			}},
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "networking.k8s.io/v1",
				"kind":       "NetworkPolicy",
				"metadata":   meta("scav-default-deny", t.Name),
				"spec": map[string]any{
					"podSelector": map[string]any{},
					"policyTypes": strs("Ingress", "Egress"),
				},
			}},
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "networking.k8s.io/v1",
				"kind":       "NetworkPolicy",
				"metadata":   meta("scav-egress", t.Name),
				"spec": map[string]any{
					"podSelector": map[string]any{},
					"policyTypes": strs("Egress"),
					"egress":      egressRules(egress),
				},
			}},
		)
	}
	return cluster, namespaced
}

// ServerPodCIDR is the range of the server node's own pods, outside the pool
// agents draw from. CoreDNS runs there. The README tells operators to use it.
var ServerPodCIDR = netip.MustParsePrefix("10.39.255.0/24")

// egressRules lets a tenant pod ask DNS of the pod ranges only, which hold
// CoreDNS and a node's own resolver, so port 53 is no tunnel out. Each egress
// CIDR is opened less the tailnet ranges.
func egressRules(egress []netip.Prefix) []any {
	rules := []any{map[string]any{
		"to": []any{
			map[string]any{"ipBlock": map[string]any{"cidr": enrol.ClusterCIDR.String()}},
			map[string]any{"ipBlock": map[string]any{"cidr": ServerPodCIDR.String()}},
		},
		"ports": []any{
			map[string]any{"protocol": "UDP", "port": int64(53)},
			map[string]any{"protocol": "TCP", "port": int64(53)},
		},
	}}
	for _, p := range egress {
		block, inside := map[string]any{"cidr": p.String()}, false
		for _, tn := range tailnets {
			switch {
			case !tn.Overlaps(p):
			case p.Bits() >= tn.Bits():
				// Inside a tailnet range. An except must lie inside its cidr,
				// so the whole CIDR goes.
				inside = true
			default:
				block["except"] = strs(tn.String())
			}
		}
		if inside {
			continue
		}
		rules = append(rules, map[string]any{
			"to": []any{map[string]any{"ipBlock": block}},
		})
	}
	return rules
}

// tailnets are the Tailscale address ranges, which an egress CIDR never
// opens to tenant pods. The agent's pod firewall drops them too.
var tailnets = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// gvrOf returns the resource of an object TenancyObjects made.
func gvrOf(o *unstructured.Unstructured) (schema.GroupVersionResource, error) {
	gvr, ok := gvrs[o.GetKind()]
	if !ok {
		return gvr, fmt.Errorf("no resource known for kind %s", o.GetKind())
	}
	return gvr, nil
}
