package controller_test

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/juanfont/scavengers/internal/server/controller"
	"github.com/juanfont/scavengers/internal/server/controller/celtest"
	"github.com/juanfont/scavengers/internal/server/types"
)

func slot(cpu, mem string) types.Slot {
	return types.Slot{CPU: resource.MustParse(cpu), Memory: resource.MustParse(mem)}
}

var oneSlot = map[string]types.Slot{"a": slot("8", "32Gi")}

const classLabel = "node-restriction.kubernetes.io/scav-gpu-class"

// goodJob is what scav run makes.
func goodJob() map[string]any {
	res := map[string]any{
		"cpu": "8", "memory": "32Gi", "ephemeral-storage": "50Gi", "nvidia.com/gpu": "1",
	}
	req := map[string]any{}
	for k, v := range res {
		req[k] = v
	}
	return map[string]any{"spec": map[string]any{
		"backoffLimit": int64(6),
		"podFailurePolicy": map[string]any{"rules": []any{map[string]any{
			"action":          "Ignore",
			"onPodConditions": []any{map[string]any{"type": "scav.dev/Reclaimed", "status": "True"}},
		}}},
		"template": map[string]any{"spec": map[string]any{
			"restartPolicy":                 "Never",
			"terminationGracePeriodSeconds": int64(30),
			"nodeSelector":                  map[string]any{classLabel: "a"},
			"securityContext": map[string]any{
				"runAsNonRoot":   true,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
			"containers": []any{map[string]any{
				"name":      "main",
				"resources": map[string]any{"limits": res, "requests": req},
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"capabilities":             map[string]any{"drop": []any{"ALL"}},
				},
			}},
		}},
	}}
}

func pod(j map[string]any) map[string]any {
	return j["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
}

func ctr(j map[string]any) map[string]any {
	return pod(j)["containers"].([]any)[0].(map[string]any)
}

func lim(j map[string]any) map[string]any {
	return ctr(j)["resources"].(map[string]any)["limits"].(map[string]any)
}

func TestJobRulesGoodJobPasses(t *testing.T) {
	rules := controller.JobRules(oneSlot)
	if got := celtest.Failing(t, rules, goodJob()); len(got) != 0 {
		t.Fatalf("good job fails %v", got)
	}
}

func TestJobRulesOnePerRule(t *testing.T) {
	two := map[string]types.Slot{"a": slot("8", "32Gi"), "b": slot("16", "64Gi")}
	tests := []struct {
		name   string
		slots  map[string]types.Slot
		mutate func(j map[string]any)
		want   string
	}{
		{"init container with a gpu", oneSlot, func(j map[string]any) {
			c := ctr(j)
			pod(j)["initContainers"] = []any{map[string]any{"name": "i", "resources": c["resources"]}}
		}, "one-pod"},
		{"sidecar", oneSlot, func(j map[string]any) {
			pod(j)["initContainers"] = []any{map[string]any{"name": "i", "restartPolicy": "Always"}}
		}, "one-pod"},
		{"completions", oneSlot, func(j map[string]any) { j["spec"].(map[string]any)["completions"] = int64(2) }, "one-pod"},
		{"pod level resources", oneSlot, func(j map[string]any) {
			pod(j)["resources"] = map[string]any{"limits": map[string]any{"cpu": "64"}}
		}, "slot"},
		{"resource claims", oneSlot, func(j map[string]any) {
			pod(j)["resourceClaims"] = []any{map[string]any{"name": "c"}}
		}, "slot"},
		{"container claims", oneSlot, func(j map[string]any) {
			ctr(j)["resources"].(map[string]any)["claims"] = []any{map[string]any{"name": "c"}}
		}, "slot"},
		{"hugepages", oneSlot, func(j map[string]any) {
			lim(j)["hugepages-2Mi"] = "1Gi"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["hugepages-2Mi"] = "1Gi"
		}, "one-gpu"},
		{"mig", oneSlot, func(j map[string]any) {
			lim(j)["nvidia.com/mig-1g.5gb"] = "1"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["nvidia.com/mig-1g.5gb"] = "1"
		}, "one-gpu"},
		{"priority class", oneSlot, func(j map[string]any) { pod(j)["priorityClassName"] = "system-node-critical" }, "no-scheduler"},
		{"fail job before the ignore", oneSlot, func(j map[string]any) {
			spec := j["spec"].(map[string]any)["podFailurePolicy"].(map[string]any)
			spec["rules"] = append([]any{map[string]any{"action": "FailJob", "onExitCodes": map[string]any{"operator": "In", "values": []any{int64(1)}}}}, spec["rules"].([]any)...)
		}, "reclaim-policy"},
		{"host pid", oneSlot, func(j map[string]any) { pod(j)["hostPID"] = true }, "no-host"},
		{"host ipc", oneSlot, func(j map[string]any) { pod(j)["hostIPC"] = true }, "no-host"},
		{"parallelism", oneSlot, func(j map[string]any) { j["spec"].(map[string]any)["parallelism"] = int64(2) }, "one-pod"},
		{"two containers", oneSlot, func(j map[string]any) {
			pod(j)["containers"] = append(pod(j)["containers"].([]any), ctr(j))
		}, "one-pod"},
		{"two gpus", oneSlot, func(j map[string]any) {
			lim(j)["nvidia.com/gpu"] = "2"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["nvidia.com/gpu"] = "2"
		}, "one-gpu"},
		{"cpu over slot", oneSlot, func(j map[string]any) {
			lim(j)["cpu"] = "9"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["cpu"] = "9"
		}, "slot"},
		{"memory over slot", oneSlot, func(j map[string]any) {
			lim(j)["memory"] = "33Gi"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["memory"] = "33Gi"
		}, "slot"},
		{"unknown class", oneSlot, func(j map[string]any) { pod(j)["nodeSelector"].(map[string]any)[classLabel] = "zzz" }, "slot"},
		{"unpinned over smallest", two, func(j map[string]any) {
			delete(pod(j), "nodeSelector")
			lim(j)["cpu"] = "12"
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["cpu"] = "12"
		}, "slot"},
		{"request below limit", oneSlot, func(j map[string]any) {
			ctr(j)["resources"].(map[string]any)["requests"].(map[string]any)["nvidia.com/gpu"] = "0"
		}, "limits-equal-requests"},
		{"no ephemeral limit", oneSlot, func(j map[string]any) {
			delete(lim(j), "ephemeral-storage")
			delete(ctr(j)["resources"].(map[string]any)["requests"].(map[string]any), "ephemeral-storage")
		}, "ephemeral-storage"},
		{"on failure", oneSlot, func(j map[string]any) { pod(j)["restartPolicy"] = "OnFailure" }, "restart-never"},
		{"backoff", oneSlot, func(j map[string]any) { j["spec"].(map[string]any)["backoffLimit"] = int64(5) }, "backoff"},
		{"grace", oneSlot, func(j map[string]any) { pod(j)["terminationGracePeriodSeconds"] = int64(31) }, "grace"},
		{"no pod failure policy", oneSlot, func(j map[string]any) { delete(j["spec"].(map[string]any), "podFailurePolicy") }, "reclaim-policy"},
		{"node name", oneSlot, func(j map[string]any) { pod(j)["nodeName"] = "n1" }, "no-node-name"},
		{"scheduler", oneSlot, func(j map[string]any) { pod(j)["schedulerName"] = "x" }, "no-scheduler"},
		{"held toleration", oneSlot, func(j map[string]any) {
			pod(j)["tolerations"] = []any{map[string]any{"key": "scav.dev/held", "operator": "Exists"}}
		}, "no-scav-tolerations"},
		{"tolerate all", oneSlot, func(j map[string]any) {
			pod(j)["tolerations"] = []any{map[string]any{"operator": "Exists"}}
		}, "no-scav-tolerations"},
		{"runtime class", oneSlot, func(j map[string]any) { pod(j)["runtimeClassName"] = "runc" }, "no-runtime-class"},
		{"privileged", oneSlot, func(j map[string]any) {
			ctr(j)["securityContext"].(map[string]any)["privileged"] = true
		}, "no-privilege"},
		{"host network", oneSlot, func(j map[string]any) { pod(j)["hostNetwork"] = true }, "no-host"},
		{"host path", oneSlot, func(j map[string]any) {
			pod(j)["volumes"] = []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/"}}}
		}, "no-host"},
		{"no drop ALL", oneSlot, func(j map[string]any) {
			ctr(j)["securityContext"].(map[string]any)["capabilities"] = map[string]any{"drop": []any{"NET_RAW"}}
		}, "restricted"},
		{"container unconfined", oneSlot, func(j map[string]any) {
			ctr(j)["securityContext"].(map[string]any)["seccompProfile"] = map[string]any{"type": "Unconfined"}
		}, "restricted"},
		{"container runs as root", oneSlot, func(j map[string]any) {
			ctr(j)["securityContext"].(map[string]any)["runAsNonRoot"] = false
		}, "restricted"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			j := goodJob()
			tc.mutate(j)
			got := celtest.Failing(t, controller.JobRules(tc.slots), j)
			if !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("failed %v, want only %s", got, tc.want)
			}
		})
	}
}

func TestJobRulesUnpinnedFitsSmallest(t *testing.T) {
	two := map[string]types.Slot{"a": slot("8", "32Gi"), "b": slot("16", "64Gi")}
	j := goodJob()
	delete(pod(j), "nodeSelector")
	if got := celtest.Failing(t, controller.JobRules(two), j); len(got) != 0 {
		t.Fatalf("unpinned job in the smallest slot fails %v", got)
	}
}

func TestJobRulesMessages(t *testing.T) {
	for _, r := range controller.JobRules(oneSlot) {
		if r.Message == "" {
			t.Errorf("rule %s has no message", r.ID)
		}
	}
	ids := []string{"one-pod", "one-gpu", "slot", "limits-equal-requests", "ephemeral-storage", "restart-never", "backoff",
		"grace", "reclaim-policy", "no-node-name", "no-scheduler", "no-scav-tolerations", "no-runtime-class", "no-privilege",
		"no-host", "restricted"}
	var got []string
	for _, r := range controller.JobRules(oneSlot) {
		got = append(got, r.ID)
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("rule ids %v", got)
	}
}

func TestPolicyObjects(t *testing.T) {
	objs := controller.PolicyObjects(oneSlot)
	get := func(kind, name string) map[string]any {
		t.Helper()
		for _, o := range objs {
			if o.GetKind() == kind && o.GetName() == name {
				return o.Object["spec"].(map[string]any)
			}
		}
		t.Fatalf("no %s %s", kind, name)
		return nil
	}
	if len(objs) != 6 {
		t.Fatalf("%d objects, want 6", len(objs))
	}
	for _, name := range []string{"scav-job-rules", "scav-no-bare-pods"} {
		p := get("ValidatingAdmissionPolicy", name)
		if p["failurePolicy"] != "Fail" {
			t.Errorf("%s failurePolicy %v", name, p["failurePolicy"])
		}
		mc := p["matchConditions"].([]any)[0].(map[string]any)
		if mc["name"] != "users-only" || mc["expression"] != "!request.userInfo.username.startsWith('system:')" {
			t.Errorf("%s match condition %v", name, mc)
		}
		sel := p["matchConstraints"].(map[string]any)["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)
		if sel["scav.dev/tenant"] != "true" {
			t.Errorf("%s namespace selector %v", name, sel)
		}
		b := get("ValidatingAdmissionPolicyBinding", name)
		if b["policyName"] != name || !slices.Equal(b["validationActions"].([]any), []any{"Deny"}) {
			t.Errorf("binding of %s: %v", name, b)
		}
	}

	job := get("ValidatingAdmissionPolicy", "scav-job-rules")
	rule := job["matchConstraints"].(map[string]any)["resourceRules"].([]any)[0].(map[string]any)
	if !slices.Equal(rule["operations"].([]any), []any{"CREATE", "UPDATE"}) || !slices.Equal(rule["resources"].([]any), []any{"jobs"}) {
		t.Errorf("job rule scope %v", rule)
	}
	vs := job["validations"].([]any)
	rules := controller.JobRules(oneSlot)
	if len(vs) != len(rules) {
		t.Fatalf("%d validations for %d rules", len(vs), len(rules))
	}
	for i, v := range vs {
		m := v.(map[string]any)
		if !strings.HasPrefix(m["message"].(string), "scav rule "+rules[i].ID+": ") || m["expression"] != rules[i].Expression {
			t.Errorf("validation %d is %v", i, m)
		}
	}

	bare := get("ValidatingAdmissionPolicy", "scav-no-bare-pods")
	if m := bare["validations"].([]any)[0].(map[string]any)["message"]; m != "scav rule no-bare-pods: submit a Job, not a Pod" {
		t.Errorf("bare pod message %q", m)
	}
	brule := bare["matchConstraints"].(map[string]any)["resourceRules"].([]any)[0].(map[string]any)
	if !slices.Equal(brule["operations"].([]any), []any{"CREATE"}) || !slices.Equal(brule["resources"].([]any), []any{"pods"}) {
		t.Errorf("bare pod scope %v", brule)
	}

	pin := get("MutatingAdmissionPolicy", "scav-pin-runtime")
	expr := pin["mutations"].([]any)[0].(map[string]any)["applyConfiguration"].(map[string]any)["expression"].(string)
	if !strings.Contains(expr, `runtimeClassName: "scav"`) || !strings.Contains(expr, `dnsPolicy: "Default"`) {
		t.Errorf("pin expression %q", expr)
	}
	if pin["failurePolicy"] != "Fail" || pin["reinvocationPolicy"] != "IfNeeded" {
		t.Errorf("pin policy %v %v", pin["failurePolicy"], pin["reinvocationPolicy"])
	}
	if _, has := pin["matchConditions"]; has {
		t.Error("the runtime pin must cover system users too")
	}
	if get("MutatingAdmissionPolicyBinding", "scav-pin-runtime")["policyName"] != "scav-pin-runtime" {
		t.Error("mutating binding names no policy")
	}
}
