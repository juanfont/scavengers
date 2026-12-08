package controller

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/server/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func testQuota() Quota {
	return Quota{"team-a": {"rtx4090-24g": {
		GPUs: 2, CPU: resource.MustParse("4"), Memory: resource.MustParse("8Gi"),
	}}}
}

var (
	teams   = []types.Team{{Name: "team-a"}, {Name: "team-b"}}
	classes = []string{"rtx4090-24g", "a100-80g"}
)

func byName(objs []*unstructured.Unstructured, name string) *unstructured.Unstructured {
	for _, o := range objs {
		if o.GetName() == name {
			return o
		}
	}
	return nil
}

func TestKueueObjectsLayout(t *testing.T) {
	d := KueueObjects(teams, classes, testQuota(), false)

	if len(d.Flavors) != 2 || len(d.ClusterQueues) != 2 || len(d.Namespaces) != 2 || len(d.LocalQueues) != 2 {
		t.Fatalf("counts %d %d %d %d", len(d.Flavors), len(d.ClusterQueues), len(d.Namespaces), len(d.LocalQueues))
	}

	f := byName(d.Flavors, "a100-80g")
	labels, _, _ := unstructured.NestedStringMap(f.Object, "spec", "nodeLabels")
	if labels["node-restriction.kubernetes.io/scav-gpu-class"] != "a100-80g" || f.GetAPIVersion() != "kueue.x-k8s.io/v1beta2" {
		t.Fatalf("flavor %v", f.Object)
	}

	ns := byName(d.Namespaces, "team-b")
	if ns.GetLabels()["scav.dev/tenant"] != "true" || ns.GetLabels()["scav.dev/team"] != "team-b" {
		t.Fatalf("namespace labels %v", ns.GetLabels())
	}

	for i, q := range d.LocalQueues {
		cq, _, _ := unstructured.NestedString(q.Object, "spec", "clusterQueue")
		if q.GetName() != "default" || q.GetNamespace() != teams[i].Name || cq != teams[i].Name {
			t.Fatalf("local queue %v", q.Object)
		}
	}
}

func TestKueueObjectsClusterQueue(t *testing.T) {
	d := KueueObjects(teams, classes, testQuota(), false)
	for _, name := range []string{"team-a", "team-b"} {
		cq := byName(d.ClusterQueues, name)
		o := cq.Object
		if v, _, _ := unstructured.NestedString(o, "spec", "cohortName"); v != "org" {
			t.Fatalf("cohort %q", v)
		}
		if v, _, _ := unstructured.NestedString(o, "spec", "namespaceSelector", "matchLabels", "scav.dev/team"); v != name {
			t.Fatalf("selector %q", v)
		}
		if v, _, _ := unstructured.NestedString(o, "spec", "preemption", "reclaimWithinCohort"); v != "Any" {
			t.Fatalf("reclaimWithinCohort %q", v)
		}
		if v, _, _ := unstructured.NestedString(o, "spec", "preemption", "withinClusterQueue"); v != "LowerPriority" {
			t.Fatalf("withinClusterQueue %q", v)
		}
		if v, _, _ := unstructured.NestedString(o, "spec", "flavorFungibility", "whenCanPreempt"); v != "MayStopSearch" {
			t.Fatalf("whenCanPreempt %q", v)
		}
		groups, _, _ := unstructured.NestedSlice(o, "spec", "resourceGroups")
		if len(groups) != 1 {
			t.Fatalf("groups %v", groups)
		}
		g := groups[0].(map[string]any)
		covered := g["coveredResources"].([]any)
		if len(covered) != 3 || covered[0] != "cpu" || covered[1] != "memory" || covered[2] != "nvidia.com/gpu" {
			t.Fatalf("covered %v", covered)
		}
		fl := g["flavors"].([]any)
		if len(fl) != 2 {
			t.Fatalf("every class must be listed, got %v", fl)
		}
		for _, x := range fl {
			fm := x.(map[string]any)
			res := fm["resources"].([]any)
			if len(res) != 3 {
				t.Fatalf("resources %v", res)
			}
			got := map[string]any{}
			for _, r := range res {
				rm := r.(map[string]any)
				got[rm["name"].(string)] = rm["nominalQuota"]
			}
			want := map[string]any{"cpu": "0", "memory": "0", "nvidia.com/gpu": "0"}
			if name == "team-a" && fm["name"] == "rtx4090-24g" {
				want = map[string]any{"cpu": "4", "memory": "8Gi", "nvidia.com/gpu": "2"}
			}
			for k, v := range want {
				if got[k] != v {
					t.Fatalf("%s %v %s = %v, want %v", name, fm["name"], k, got[k], v)
				}
			}
		}
	}
}

// fakeDyn stands in for the API server. The fake tracker cannot create an
// object from an apply patch, so the reactor stores the applied object.
func fakeDyn() *dynamicfake.FakeDynamicClient {
	c := newFake()
	c.PrependReactor("patch", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		pa := a.(k8stesting.PatchAction)
		if pa.GetPatchType() != k8stypes.ApplyPatchType {
			return false, nil, nil
		}
		o := &unstructured.Unstructured{}
		if err := json.Unmarshal(pa.GetPatch(), &o.Object); err != nil {
			return true, nil, err
		}
		gvr := pa.GetResource()
		err := c.Tracker().Create(gvr, o, pa.GetNamespace())
		if apierrors.IsAlreadyExists(err) {
			err = c.Tracker().Update(gvr, o, pa.GetNamespace())
		}
		return true, o, err
	})
	return c
}

func newFake() *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		flavorGVR:             "ResourceFlavorList",
		clusterQueueGVR:       "ClusterQueueList",
		localQueueGVR:         "LocalQueueList",
		namespaceGVR:          "NamespaceList",
		clusterRoleGVR:        "ClusterRoleList",
		clusterRoleBindingGVR: "ClusterRoleBindingList",
		roleBindingGVR:        "RoleBindingList",
		serviceAccountGVR:     "ServiceAccountList",
		runtimeClassGVR:       "RuntimeClassList",
		networkPolicyGVR:      "NetworkPolicyList",
		workloadGVR:           "WorkloadList",
	})
}

func TestKueueObjectsValidate(t *testing.T) {
	ctx := context.Background()
	dyn := fakeDyn()
	d := KueueObjects(teams, classes, testQuota(), false)
	for i := 0; i < 2; i++ {
		if err := ApplyKueue(ctx, dyn, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		gvr  schema.GroupVersionResource
		ns   string
		name string
	}{
		{flavorGVR, "", "rtx4090-24g"},
		{clusterQueueGVR, "", "team-a"},
		{namespaceGVR, "", "team-b"},
		{localQueueGVR, "team-a", "default"},
	} {
		if _, err := dyn.Resource(c.gvr).Namespace(c.ns).Get(ctx, c.name, metav1.GetOptions{}); err != nil {
			t.Fatalf("%s %s: %v", c.gvr.Resource, c.name, err)
		}
	}
}

func TestStopPolicyIsDeclarative(t *testing.T) {
	ctx := context.Background()
	dyn := fakeDyn()
	more := append([]types.Team{}, teams...)
	more = append(more, types.Team{Name: "team-c"})
	for _, c := range []struct {
		hold bool
		want string
	}{{true, "Hold"}, {false, "None"}} {
		if err := ApplyKueue(ctx, dyn, KueueObjects(more, classes, testQuota(), c.hold)); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"team-a", "team-b", "team-c"} {
			o, err := dyn.Resource(clusterQueueGVR).Get(ctx, n, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if v, _, _ := unstructured.NestedString(o.Object, "spec", "stopPolicy"); v != c.want {
				t.Fatalf("%s stopPolicy %q, want %q", n, v, c.want)
			}
		}
	}
}

func TestManagedByLabel(t *testing.T) {
	d := KueueObjects(teams, classes, testQuota(), false)
	for _, l := range [][]*unstructured.Unstructured{d.Flavors, d.ClusterQueues, d.Namespaces, d.LocalQueues} {
		for _, o := range l {
			if o.GetLabels()["app.kubernetes.io/managed-by"] != "scav-controller" {
				t.Fatalf("%s %s labels %v", o.GetKind(), o.GetName(), o.GetLabels())
			}
		}
	}
	if byName(d.Namespaces, "team-a").GetLabels()["scav.dev/tenant"] != "true" {
		t.Fatal("tenant label lost")
	}
}

func TestClusterQueueFlavorsMatchFlavorObjects(t *testing.T) {
	d := KueueObjects(teams, classes, testQuota(), false)
	for _, cq := range d.ClusterQueues {
		groups, _, _ := unstructured.NestedSlice(cq.Object, "spec", "resourceGroups")
		fl := groups[0].(map[string]any)["flavors"].([]any)
		for i, f := range fl {
			if f.(map[string]any)["name"] != d.Flavors[i].GetName() || d.Flavors[i].GetName() != classes[i] {
				t.Fatalf("flavor %d is %v", i, f)
			}
		}
	}
}

// A team removed from the config keeps its ClusterQueue, with nothing to lend
// and not held.
func TestRemovedTeamQueueZeroed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	old := append([]types.Team{}, teams...)
	old = append(old, types.Team{Name: "team-old"})
	q := Quota{"team-old": {classes[0]: {GPUs: 3, CPU: resource.MustParse("8"), Memory: resource.MustParse("16Gi")}}}
	if err := ApplyKueue(ctx, h.dyn, KueueObjects(old, classes, q, true)); err != nil {
		t.Fatal(err)
	}
	other := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": kueueAPI,
		"kind":       "ClusterQueue",
		"metadata":   map[string]any{"name": "other"},
		"spec":       map[string]any{"stopPolicy": "Hold"},
	}}
	if err := h.dyn.Tracker().Create(clusterQueueGVR, other, ""); err != nil {
		t.Fatal(err)
	}

	h.now = t0.Add(time.Minute)
	h.at(time.Minute)

	o, err := h.dyn.Resource(clusterQueueGVR).Get(ctx, "team-old", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _, _ := unstructured.NestedString(o.Object, "spec", "stopPolicy"); v != "Hold" {
		t.Errorf("team-old stopPolicy %q, want Hold", v)
	}
	groups, _, _ := unstructured.NestedSlice(o.Object, "spec", "resourceGroups")
	n := 0
	for _, g := range groups {
		for _, f := range g.(map[string]any)["flavors"].([]any) {
			for _, r := range f.(map[string]any)["resources"].([]any) {
				rm := r.(map[string]any)
				n++
				if rm["nominalQuota"] != "0" {
					t.Errorf("team-old %v %v quota %v, want 0", f.(map[string]any)["name"], rm["name"], rm["nominalQuota"])
				}
			}
		}
	}
	if n != len(classes)*3 {
		t.Errorf("team-old has %d resources, want %d", n, len(classes)*3)
	}
	if v, _, _ := unstructured.NestedString(o.Object, "spec", "cohortName"); v != cohortName {
		t.Errorf("team-old cohort %q", v)
	}

	o, err = h.dyn.Resource(clusterQueueGVR).Get(ctx, "other", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _, _ := unstructured.NestedString(o.Object, "spec", "stopPolicy"); v != "Hold" {
		t.Errorf("unmanaged queue changed, stopPolicy %q", v)
	}
	if q := h.gpuQuota("team-a", classes[0]); q != "0" {
		t.Errorf("team-a quota %s", q)
	}
}
