package controller

import (
	"fmt"
	"sort"

	"github.com/juanfont/scavengers/internal/server/types"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	admissionAPI = "admissionregistration.k8s.io/v1"

	policyJobRules   = "scav-job-rules"
	policyNoBarePods = "scav-no-bare-pods"
	policyPinRuntime = "scav-pin-runtime"

	// podSpec is the pod template of the Job being checked.
	podSpec = "object.spec.template.spec"

	gpuResource = "nvidia.com/gpu"

	// allowedResources are the only resources a tenant container may name.
	allowedResources = "['cpu', 'memory', 'ephemeral-storage', '" + gpuResource + "']"
)

var (
	validatingPolicyGVR        = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicies"}
	validatingPolicyBindingGVR = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicybindings"}
	mutatingPolicyGVR          = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingadmissionpolicies"}
	mutatingPolicyBindingGVR   = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingadmissionpolicybindings"}
)

// Rule is one check on a tenant's Job. Expression is CEL over object, the Job.
type Rule struct {
	ID, Expression, Message string
}

// limitOf is an expression for a container's limit on resource, a string
// quantity. The container must have the limit.
func limitOf(res string) string { return fmt.Sprintf("c.resources.limits['%s']", res) }

const hasLimits = "has(c.resources) && has(c.resources.limits)"

// JobRules returns the rules a tenant's Job must satisfy, in the order of the
// design's table. slots is the CPU and memory of one GPU by class.
func JobRules(slots map[string]types.Slot) []Rule {
	const (
		ps         = podSpec
		classMatch = "has(" + ps + ".nodeSelector) && '" + classLabel + "' in " + ps + ".nodeSelector"
		classOf    = ps + ".nodeSelector['" + classLabel + "']"
	)
	boolOff := func(field string) string {
		return fmt.Sprintf("(!has(%s.%s) || !%s.%s)", ps, field, ps, field)
	}
	sec := "c.securityContext"
	psc := ps + ".securityContext"
	restricted := fmt.Sprintf(
		"(has(%[1]s) && has(%[1]s.runAsNonRoot) ? %[1]s.runAsNonRoot : has(%[2]s) && has(%[2]s.runAsNonRoot) && %[2]s.runAsNonRoot)"+
			" && has(%[1]s) && has(%[1]s.allowPrivilegeEscalation) && !%[1]s.allowPrivilegeEscalation"+
			" && has(%[1]s.capabilities) && has(%[1]s.capabilities.drop) && 'ALL' in %[1]s.capabilities.drop"+
			" && (has(%[1]s.seccompProfile) ? %[1]s.seccompProfile.type == 'RuntimeDefault' : has(%[2]s) && has(%[2]s.seccompProfile) && %[2]s.seccompProfile.type == 'RuntimeDefault')",
		sec, psc)

	return []Rule{
		{
			ID: "one-pod",
			Expression: "(!has(object.spec.parallelism) || object.spec.parallelism == 1)" +
				" && (!has(object.spec.completions) || object.spec.completions == 1)" +
				" && size(" + ps + ".containers) == 1" +
				" && (!has(" + ps + ".initContainers) || size(" + ps + ".initContainers) == 0)",
			Message: "a Job runs one pod with one container, and no init containers or sidecars",
		},
		{
			ID: "one-gpu",
			Expression: ps + ".containers.all(c, " + hasLimits + " && '" + gpuResource + "' in c.resources.limits" +
				" && quantity(" + limitOf(gpuResource) + ").compareTo(quantity('1')) == 0" +
				" && c.resources.limits.all(k, k in " + allowedResources + ")" +
				" && (!has(c.resources.requests) || c.resources.requests.all(k, k in " + allowedResources + ")))",
			Message: "the container must limit " + gpuResource + " to exactly 1 and name only cpu, memory, ephemeral-storage and " + gpuResource,
		},
		{
			ID:         "slot",
			Expression: slotExpression(slots, classMatch, classOf),
			Message:    "cpu and memory limits must fit one GPU slot of the class, or of the smallest class when the Job does not pick one, with no pod level resources or resource claims",
		},
		{
			ID: "limits-equal-requests",
			Expression: ps + ".containers.all(c, " + hasLimits + " && has(c.resources.requests)" +
				" && size(c.resources.limits) == size(c.resources.requests)" +
				" && c.resources.limits.all(k, k in c.resources.requests && quantity(c.resources.requests[k]).compareTo(quantity(c.resources.limits[k])) == 0))",
			Message: "requests must equal limits",
		},
		{
			ID:         "ephemeral-storage",
			Expression: ps + ".containers.all(c, " + hasLimits + " && 'ephemeral-storage' in c.resources.limits)",
			Message:    "the container must limit ephemeral-storage",
		},
		{
			ID:         "restart-never",
			Expression: "has(" + ps + ".restartPolicy) && " + ps + ".restartPolicy == 'Never'",
			Message:    "restartPolicy must be Never",
		},
		{
			ID:         "backoff",
			Expression: "!has(object.spec.backoffLimit) || object.spec.backoffLimit >= 6",
			Message:    "backoffLimit must be at least 6, so reclaims do not use it up",
		},
		{
			ID:         "grace",
			Expression: "!has(" + ps + ".terminationGracePeriodSeconds) || " + ps + ".terminationGracePeriodSeconds <= 30",
			Message:    "terminationGracePeriodSeconds must be at most 30",
		},
		{
			ID: "reclaim-policy",
			Expression: "has(object.spec.podFailurePolicy) && size(object.spec.podFailurePolicy.rules) > 0" +
				" && object.spec.podFailurePolicy.rules[0].action == 'Ignore'" +
				" && has(object.spec.podFailurePolicy.rules[0].onPodConditions)" +
				" && object.spec.podFailurePolicy.rules[0].onPodConditions.exists(pc, pc.type == 'scav.dev/Reclaimed' && (!has(pc.status) || pc.status == 'True'))",
			Message: "podFailurePolicy needs an Ignore rule on condition scav.dev/Reclaimed as its first rule",
		},
		{
			ID:         "no-node-name",
			Expression: "!has(" + ps + ".nodeName) || " + ps + ".nodeName == ''",
			Message:    "nodeName must not be set",
		},
		{
			ID: "no-scheduler",
			Expression: "(!has(" + ps + ".schedulerName) || " + ps + ".schedulerName in ['', 'default-scheduler'])" +
				" && (!has(" + ps + ".priorityClassName) || " + ps + ".priorityClassName == '')",
			Message: "schedulerName and priorityClassName must not be set",
		},
		{
			ID: "no-scav-tolerations",
			Expression: "!has(" + ps + ".tolerations) || " + ps + ".tolerations.all(t, " +
				"!(has(t.key) && t.key.startsWith('scav.dev/'))" +
				" && !((!has(t.key) || t.key == '') && has(t.operator) && t.operator == 'Exists'))",
			Message: "tolerations must not match scav.dev/ taints or every taint",
		},
		{
			ID:         "no-runtime-class",
			Expression: "!has(" + ps + ".runtimeClassName) || " + ps + ".runtimeClassName == ''",
			Message:    "runtimeClassName must not be set",
		},
		{
			ID:         "no-privilege",
			Expression: ps + ".containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)",
			Message:    "containers must not be privileged",
		},
		{
			ID: "no-host",
			Expression: boolOff("hostNetwork") + " && " + boolOff("hostPID") + " && " + boolOff("hostIPC") +
				" && (!has(" + ps + ".volumes) || " + ps + ".volumes.all(v, !has(v.hostPath)))",
			Message: "host namespaces and hostPath volumes are not allowed",
		},
		{
			ID:         "restricted",
			Expression: ps + ".containers.all(c, " + restricted + ")",
			Message:    "containers must run as non-root, drop ALL capabilities, refuse privilege escalation and use the RuntimeDefault seccomp profile",
		},
	}
}

// slotExpression holds when each container's cpu and memory limits fit the
// slot of the class the Job names, or the smallest of every slot when it names
// none. An unknown class, or no slots at all, never fits.
func slotExpression(slots map[string]types.Slot, classMatch, classOf string) string {
	fits := func(s types.Slot) string {
		return fmt.Sprintf("quantity(%s).compareTo(quantity('%s')) <= 0 && quantity(%s).compareTo(quantity('%s')) <= 0",
			limitOf("cpu"), s.CPU.String(), limitOf("memory"), s.Memory.String())
	}
	names := make([]string, 0, len(slots))
	for n := range slots {
		names = append(names, n)
	}
	sort.Strings(names)

	pinned := "false"
	for i := len(names) - 1; i >= 0; i-- {
		pinned = fmt.Sprintf("%s == %q ? (%s) : %s", classOf, names[i], fits(slots[names[i]]), pinned)
	}
	unpinned := "false"
	if len(names) > 0 {
		unpinned = fits(types.SmallestSlot(slots))
	}
	return "!has(" + podSpec + ".resources) && (!has(" + podSpec + ".resourceClaims) || size(" + podSpec + ".resourceClaims) == 0)" +
		" && " + podSpec + ".containers.all(c, " + hasLimits + " && (!has(c.resources.claims) || size(c.resources.claims) == 0)" +
		" && 'cpu' in c.resources.limits && 'memory' in c.resources.limits && (" +
		classMatch + " ? (" + pinned + ") : (" + unpinned + ")))"
}

// usersOnly matches requests by people and their tools. The control plane's
// own identities, Kueue and the Job controller among them, are not held to
// the rules. It also exempts service accounts in tenant namespaces, which hold
// no RBAC today. A future RoleBinding to one would bypass these rules.
func usersOnly() []any {
	return []any{map[string]any{
		"name":       "users-only",
		"expression": "!request.userInfo.username.startsWith('system:')",
	}}
}

func tenantMatch(group, resource string, operations ...string) map[string]any {
	return map[string]any{
		"namespaceSelector": map[string]any{
			"matchLabels": map[string]any{"scav.dev/tenant": "true"},
		},
		"resourceRules": []any{map[string]any{
			"apiGroups":   strs(group),
			"apiVersions": strs("v1"),
			"operations":  strs(operations...),
			"resources":   strs(resource),
		}},
	}
}

func policyObject(kind, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": admissionAPI,
		"kind":       kind,
		"metadata":   meta(name, ""),
		"spec":       spec,
	}}
}

func bindingObject(kind, name string, spec map[string]any) *unstructured.Unstructured {
	spec["policyName"] = name
	return policyObject(kind, name, spec)
}

func validations(rules []Rule) []any {
	out := make([]any, len(rules))
	for i, r := range rules {
		out[i] = map[string]any{
			"expression": r.Expression,
			"message":    "scav rule " + r.ID + ": " + r.Message,
		}
	}
	return out
}

// PolicyObjects builds the admission policies of tenant namespaces. They
// refuse a tenant's Job that breaks a rule and a Pod made by hand, and they
// pin the runtime class and the DNS policy of every tenant pod.
func PolicyObjects(slots map[string]types.Slot) []*unstructured.Unstructured {
	deny := func() map[string]any { return map[string]any{"validationActions": strs("Deny")} }

	bare := []Rule{{
		ID:         "no-bare-pods",
		Expression: "false",
		Message:    "submit a Job, not a Pod",
	}}
	pin := `Object{ spec: Object.spec{ runtimeClassName: "` + runtimeClass + `", dnsPolicy: "Default" } }`

	return []*unstructured.Unstructured{
		policyObject("ValidatingAdmissionPolicy", policyJobRules, map[string]any{
			"failurePolicy":    "Fail",
			"matchConstraints": tenantMatch("batch", "jobs", "CREATE", "UPDATE"),
			"matchConditions":  usersOnly(),
			"validations":      validations(JobRules(slots)),
		}),
		bindingObject("ValidatingAdmissionPolicyBinding", policyJobRules, deny()),
		policyObject("ValidatingAdmissionPolicy", policyNoBarePods, map[string]any{
			"failurePolicy":    "Fail",
			"matchConstraints": tenantMatch("", "pods", "CREATE"),
			"matchConditions":  usersOnly(),
			"validations":      validations(bare),
		}),
		bindingObject("ValidatingAdmissionPolicyBinding", policyNoBarePods, deny()),
		policyObject("MutatingAdmissionPolicy", policyPinRuntime, map[string]any{
			"failurePolicy":      "Fail",
			"reinvocationPolicy": "IfNeeded",
			"matchConstraints":   tenantMatch("", "pods", "CREATE"),
			"mutations": []any{map[string]any{
				"patchType":          "ApplyConfiguration",
				"applyConfiguration": map[string]any{"expression": pin},
			}},
		}),
		bindingObject("MutatingAdmissionPolicyBinding", policyPinRuntime, map[string]any{}),
	}
}
