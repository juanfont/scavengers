package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/juanfont/scavengers/internal/server/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"
)

func find(t *testing.T, objs []*unstructured.Unstructured, kind, ns, name string) *unstructured.Unstructured {
	t.Helper()
	for _, o := range objs {
		if o.GetKind() == kind && o.GetNamespace() == ns && o.GetName() == name {
			return o
		}
	}
	t.Fatalf("no %s %s/%s", kind, ns, name)
	return nil
}

func field(t *testing.T, o *unstructured.Unstructured, path ...string) any {
	t.Helper()
	v, ok, err := unstructured.NestedFieldNoCopy(o.Object, path...)
	if err != nil || !ok {
		t.Fatalf("%s %s has no %v", o.GetKind(), o.GetName(), path)
	}
	return v
}

func TestTenancyObjects(t *testing.T) {
	egress := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	cluster, namespaced := TenancyObjects(teams, "nvidia", egress)

	role := find(t, cluster, "ClusterRole", "", "scav-tenant")
	want := []any{
		map[string]any{"apiGroups": []any{"batch"}, "resources": []any{"jobs"},
			"verbs": []any{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"get", "list", "watch", "delete"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/log"}, "verbs": []any{"get"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/exec"}, "verbs": []any{"create", "get"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/portforward"}, "verbs": []any{"create", "get"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"events"}, "verbs": []any{"get", "list", "watch"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps", "secrets"},
			"verbs": []any{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}},
		map[string]any{"apiGroups": []any{"kueue.x-k8s.io"}, "resources": []any{"workloads", "localqueues"}, "verbs": []any{"get", "list", "watch"}},
	}
	if got := field(t, role, "rules"); !reflect.DeepEqual(got, any(want)) {
		t.Fatalf("scav-tenant rules %v", got)
	}

	for _, team := range []string{"team-a", "team-b"} {
		rb := find(t, namespaced, "RoleBinding", team, "scav-tenant")
		if got := field(t, rb, "subjects"); !reflect.DeepEqual(got, any([]any{map[string]any{
			"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "scav:" + team}})) {
			t.Fatalf("%s subjects %v", team, got)
		}
		if got := field(t, rb, "roleRef", "name"); got != "scav-tenant" {
			t.Fatalf("roleRef %v", got)
		}
		deny := find(t, namespaced, "NetworkPolicy", team, "scav-default-deny")
		if got := field(t, deny, "spec", "podSelector"); !reflect.DeepEqual(got, any(map[string]any{})) {
			t.Fatalf("deny selector %v", got)
		}
		if got := field(t, deny, "spec", "policyTypes"); !reflect.DeepEqual(got, any([]any{"Ingress", "Egress"})) {
			t.Fatalf("deny types %v", got)
		}
		if _, ok, _ := unstructured.NestedFieldNoCopy(deny.Object, "spec", "egress"); ok {
			t.Fatal("default-deny allows egress")
		}
		eg := find(t, namespaced, "NetworkPolicy", team, "scav-egress")
		wantEg := []any{
			map[string]any{
				"to": []any{
					map[string]any{"ipBlock": map[string]any{"cidr": "10.40.0.0/13"}},
					map[string]any{"ipBlock": map[string]any{"cidr": "10.39.255.0/24"}},
				},
				"ports": []any{
					map[string]any{"protocol": "UDP", "port": int64(53)},
					map[string]any{"protocol": "TCP", "port": int64(53)}}},
			map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "192.168.0.0/16"}}}},
		}
		if got := field(t, eg, "spec", "egress"); !reflect.DeepEqual(got, any(wantEg)) {
			t.Fatalf("egress %v", got)
		}
		if got := field(t, eg, "spec", "policyTypes"); !reflect.DeepEqual(got, any([]any{"Egress"})) {
			t.Fatalf("egress types %v", got)
		}
	}

	find(t, cluster, "ServiceAccount", "kube-system", "scav-proxy")
	imp := find(t, cluster, "ClusterRole", "", "scav-impersonate")
	if got := field(t, imp, "rules").([]any)[0]; !reflect.DeepEqual(got, any(map[string]any{
		"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}})) {
		t.Fatalf("users rule %v", got)
	}
	crb := find(t, cluster, "ClusterRoleBinding", "", "scav-proxy-impersonate")
	if got := field(t, crb, "subjects"); !reflect.DeepEqual(got, any([]any{map[string]any{
		"kind": "ServiceAccount", "name": "scav-proxy", "namespace": "kube-system"}})) {
		t.Fatalf("binding subjects %v", got)
	}
	if got := field(t, crb, "roleRef", "name"); got != "scav-impersonate" {
		t.Fatalf("binding roleRef %v", got)
	}
	rc := find(t, cluster, "RuntimeClass", "", "scav")
	if got := field(t, rc, "handler"); got != "nvidia" {
		t.Fatalf("handler %v", got)
	}
	for _, o := range append(slices.Clone(cluster), namespaced...) {
		if o.GetLabels()["app.kubernetes.io/managed-by"] != "scav-controller" {
			t.Fatalf("%s %s not labelled", o.GetKind(), o.GetName())
		}
	}
}

func TestEgressWithoutCIDRs(t *testing.T) {
	_, namespaced := TenancyObjects(teams[:1], "runc", nil)
	eg := find(t, namespaced, "NetworkPolicy", "team-a", "scav-egress")
	if n := len(field(t, eg, "spec", "egress").([]any)); n != 1 {
		t.Fatalf("%d egress rules, want only DNS", n)
	}
}

func TestEgressExceptsTailnets(t *testing.T) {
	egress := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("100.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("100.100.0.0/16"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	_, namespaced := TenancyObjects(teams[:1], "runc", egress)
	eg := find(t, namespaced, "NetworkPolicy", "team-a", "scav-egress")
	rules := field(t, eg, "spec", "egress").([]any)[1:]
	block := func(cidr string, except ...string) any {
		b := map[string]any{"cidr": cidr}
		if len(except) > 0 {
			b["except"] = strs(except...)
		}
		return map[string]any{"to": []any{map[string]any{"ipBlock": b}}}
	}
	// A CIDR inside the tailnet range cannot except it, and is dropped: an
	// except must lie inside its cidr, and the tailnet is never allowed.
	want := []any{
		block("0.0.0.0/0", "100.64.0.0/10"),
		block("100.0.0.0/8", "100.64.0.0/10"),
		block("192.168.0.0/16"),
		block("::/0", "fd7a:115c:a1e0::/48"),
		block("2001:db8::/32"),
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("egress CIDR rules\n%v\nwant\n%v", rules, want)
	}
}

func TestImpersonateGroupsSorted(t *testing.T) {
	cluster, _ := TenancyObjects([]types.Team{{Name: "b"}, {Name: "a"}}, "nvidia", nil)
	imp := find(t, cluster, "ClusterRole", "", "scav-impersonate")
	rule := field(t, imp, "rules").([]any)[1]
	want := map[string]any{"apiGroups": []any{""}, "resources": []any{"groups"}, "verbs": []any{"impersonate"},
		"resourceNames": []any{"scav:a", "scav:b"}}
	if !reflect.DeepEqual(rule, any(want)) {
		t.Fatalf("groups rule %v", rule)
	}
}

func TestNamespacesRestricted(t *testing.T) {
	d := KueueObjects(teams, classes, testQuota(), false)
	for _, ns := range d.Namespaces {
		if ns.GetLabels()["pod-security.kubernetes.io/enforce"] != "restricted" {
			t.Fatalf("namespace %s labels %v", ns.GetName(), ns.GetLabels())
		}
	}
}

func TestApplyOrder(t *testing.T) {
	dyn := fakeDyn()
	var order []string
	dyn.PrependReactor("patch", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		order = append(order, a.GetResource().Resource)
		return false, nil, nil
	})
	d := KueueObjects(teams, classes, testQuota(), false)
	d.Cluster, d.Namespaced = TenancyObjects(teams, "nvidia", nil)
	if err := ApplyKueue(context.Background(), dyn, d); err != nil {
		t.Fatal(err)
	}
	firstOf := func(r string) int { return slices.Index(order, r) }
	lastOf := func(r string) int {
		for i := len(order) - 1; i >= 0; i-- {
			if order[i] == r {
				return i
			}
		}
		return -1
	}
	for _, r := range []string{"clusterroles", "clusterrolebindings", "serviceaccounts", "runtimeclasses"} {
		if lastOf(r) < 0 || lastOf(r) > firstOf("resourceflavors") {
			t.Fatalf("%s not applied before the other objects: %v", r, order)
		}
	}
	for _, r := range []string{"rolebindings", "networkpolicies"} {
		if firstOf(r) < 0 || firstOf(r) < lastOf("namespaces") {
			t.Fatalf("%s not applied after the namespaces: %v", r, order)
		}
	}
}

func TestImpersonateNoTeams(t *testing.T) {
	// An empty resourceNames list means every name, so no teams must mean
	// no rule on groups at all.
	cluster, _ := TenancyObjects(nil, "nvidia", nil)
	imp := find(t, cluster, "ClusterRole", "", "scav-impersonate")
	rules := field(t, imp, "rules").([]any)
	if len(rules) != 1 {
		t.Fatalf("rules %v, want only the users rule", rules)
	}
	for _, r := range rules {
		if res := r.(map[string]any)["resources"]; !reflect.DeepEqual(res, any([]any{"users"})) {
			t.Fatalf("rule on %v with no teams", res)
		}
	}
}

func TestRemovedTeamLeavesImpersonation(t *testing.T) {
	groups := func(ts []types.Team) any {
		cluster, _ := TenancyObjects(ts, "nvidia", nil)
		imp := find(t, cluster, "ClusterRole", "", "scav-impersonate")
		return field(t, imp, "rules").([]any)[1].(map[string]any)["resourceNames"]
	}
	if got := groups(teams); !reflect.DeepEqual(got, any([]any{"scav:team-a", "scav:team-b"})) {
		t.Fatalf("both teams: %v", got)
	}
	if got := groups(teams[:1]); !reflect.DeepEqual(got, any([]any{"scav:team-a"})) {
		t.Fatalf("after removing team-b: %v", got)
	}
}

func rcObject(handler string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
		"metadata": map[string]any{"name": "scav"}, "handler": handler,
	}}
}

func TestRuntimeHandlerChangeRecreates(t *testing.T) {
	ctx := context.Background()
	dyn := fakeDyn()
	if _, err := dyn.Resource(runtimeClassGVR).Create(ctx, rcObject("nvidia"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// The API server refuses to change a handler.
	dyn.PrependReactor("patch", "runtimeclasses", func(a k8stesting.Action) (bool, runtime.Object, error) {
		cur, err := dyn.Tracker().Get(runtimeClassGVR, "", "scav")
		if err == nil && cur.(*unstructured.Unstructured).Object["handler"] != "runc" {
			var o unstructured.Unstructured
			_ = json.Unmarshal(a.(k8stesting.PatchAction).GetPatch(), &o.Object)
			if o.Object["handler"] != cur.(*unstructured.Unstructured).Object["handler"] {
				return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "node.k8s.io", Kind: "RuntimeClass"}, "scav", nil)
			}
		}
		return false, nil, nil
	})
	d := KueueObjects(teams, classes, testQuota(), false)
	d.Cluster, d.Namespaced = TenancyObjects(teams, "runc", nil)
	if err := ApplyKueue(ctx, dyn, d); err != nil {
		t.Fatal(err)
	}
	got, err := dyn.Resource(runtimeClassGVR).Get(ctx, "scav", metav1.GetOptions{})
	if err != nil || got.Object["handler"] != "runc" {
		t.Fatalf("runtime class %v %v", got, err)
	}
}

func TestRuntimeClassFailureDoesNotStopTheRest(t *testing.T) {
	ctx := context.Background()
	dyn := fakeDyn()
	dyn.PrependReactor("patch", "runtimeclasses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "node.k8s.io", Kind: "RuntimeClass"}, "scav", nil)
	})
	d := KueueObjects(teams, classes, testQuota(), false)
	d.Cluster, d.Namespaced = TenancyObjects(teams, "runc", nil)
	if err := ApplyKueue(ctx, dyn, d); err == nil {
		t.Fatal("the runtime class error was swallowed")
	}
	for _, c := range []struct {
		gvr  schema.GroupVersionResource
		ns   string
		name string
	}{
		{clusterQueueGVR, "", "team-a"},
		{namespaceGVR, "", "team-b"},
		{localQueueGVR, "team-a", "default"},
		{roleBindingGVR, "team-a", "scav-tenant"},
	} {
		if _, err := dyn.Resource(c.gvr).Namespace(c.ns).Get(ctx, c.name, metav1.GetOptions{}); err != nil {
			t.Fatalf("%s %s not applied: %v", c.gvr.Resource, c.name, err)
		}
	}
}

func TestPolicyFailureSkipsTenantRoleBindings(t *testing.T) {
	ctx := context.Background()
	build := func() Desired {
		d := KueueObjects(teams, classes, testQuota(), false)
		d.Cluster, d.Namespaced = TenancyObjects(teams, "runc", nil)
		d.Cluster = append(d.Cluster, PolicyObjects(map[string]types.Slot{})...)
		return d
	}
	rb := func(dyn dynamic.Interface) error {
		_, err := dyn.Resource(roleBindingGVR).Namespace("team-a").Get(ctx, "scav-tenant", metav1.GetOptions{})
		return err
	}

	dyn := fakeDyn()
	dyn.PrependReactor("patch", "validatingadmissionpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("down"))
	})
	if err := ApplyKueue(ctx, dyn, build()); err == nil {
		t.Fatal("the policy error was swallowed")
	}
	if err := rb(dyn); !apierrors.IsNotFound(err) {
		t.Fatalf("role binding after a policy failure: %v", err)
	}
	if _, err := dyn.Resource(localQueueGVR).Namespace("team-a").Get(ctx, "default", metav1.GetOptions{}); err != nil {
		t.Fatalf("local queue not applied: %v", err)
	}

	ok := fakeDyn()
	if err := ApplyKueue(ctx, ok, build()); err != nil {
		t.Fatal(err)
	}
	if err := rb(ok); err != nil {
		t.Fatalf("role binding with working policies: %v", err)
	}
}
