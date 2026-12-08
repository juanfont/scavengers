package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/juanfont/scavengers/internal/joinproto"
)

func jobPod(name, uid, node, jobUID string, finalizers ...string) *corev1.Pod {
	p := reclaimPod(name, uid, node)
	p.Finalizers = finalizers
	ctrl := true
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "j", UID: types.UID(jobUID), Controller: &ctrl}}
	return p
}

func workload(name, jobUID string, active bool, annotations map[string]any, conds ...map[string]any) *unstructured.Unstructured {
	c := make([]any, len(conds))
	for i := range conds {
		c[i] = conds[i]
	}
	meta := map[string]any{
		"name": name, "namespace": "team-a",
		"ownerReferences": []any{map[string]any{"apiVersion": "batch/v1", "kind": "Job", "name": "j", "uid": jobUID, "controller": true}},
	}
	if annotations != nil {
		meta["annotations"] = annotations
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": kueueAPI, "kind": "Workload",
		"metadata": meta,
		"spec":     map[string]any{"active": active},
		"status":   map[string]any{"conditions": c},
	}}
}

func workloadDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{workloadGVR: "WorkloadList"}, objs...)
}

func getWorkload(t *testing.T, d *dynamicfake.FakeDynamicClient, name string) *unstructured.Unstructured {
	t.Helper()
	w, err := d.Resource(workloadGVR).Namespace("team-a").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func active(t *testing.T, w *unstructured.Unstructured) bool {
	t.Helper()
	a, _, _ := unstructured.NestedBool(w.Object, "spec", "active")
	return a
}

// A reclaimed pod loses the Job tracking finalizer, so the Job controller
// neither counts it nor backs off before its replacement.
func TestMarkReclaimedDropsJobFinalizer(t *testing.T) {
	c := fake.NewSimpleClientset(jobPod("p", "u1", "n1", "job1", "other.example/keep", jobTrackingFinalizer))
	jobs, err := markReclaimedJobs(context.Background(), c, "n1", reclaimTeams, []joinproto.PodRef{{Namespace: "team-a", Name: "p", UID: "u1"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.CoreV1().Pods("team-a").Get(context.Background(), "p", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Finalizers) != 1 || p.Finalizers[0] != "other.example/keep" {
		t.Fatalf("finalizers %v, want only other.example/keep", p.Finalizers)
	}
	if !hasReclaimed(t, c, "p") {
		t.Fatal("pod not marked")
	}
	if len(jobs) != 1 || jobs[0] != (jobRef{Namespace: "team-a", UID: types.UID("job1")}) {
		t.Fatalf("jobs %v, want team-a/job1", jobs)
	}
}

// A pod already marked still loses the finalizer, because the agent repeats
// the list and the first try may have lost the race.
func TestMarkReclaimedDropsFinalizerWhenAlreadyMarked(t *testing.T) {
	p := jobPod("p", "u1", "n1", "job1", jobTrackingFinalizer)
	p.Status.Conditions = []corev1.PodCondition{{Type: ReclaimedCondition, Status: corev1.ConditionTrue}}
	c := fake.NewSimpleClientset(p)
	if _, err := markReclaimedJobs(context.Background(), c, "n1", reclaimTeams, []joinproto.PodRef{{Namespace: "team-a", Name: "p", UID: "u1"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _ := c.CoreV1().Pods("team-a").Get(context.Background(), "p", metav1.GetOptions{})
	if len(got.Finalizers) != 0 {
		t.Fatalf("finalizers %v, want none", got.Finalizers)
	}
}

// Deactivating marks the Job's Workload and switches it off. A Workload an
// admin or Kueue switched off is left alone.
func TestDeactivateReclaimed(t *testing.T) {
	d := workloadDyn(
		workload("w1", "job1", true, nil),
		workload("w2", "job2", false, nil),
	)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if err := deactivateReclaimed(context.Background(), d, []jobRef{{Namespace: "team-a", UID: "job1"}, {Namespace: "team-a", UID: "job2"}}, now); err != nil {
		t.Fatal(err)
	}
	w1 := getWorkload(t, d, "w1")
	if active(t, w1) || w1.GetAnnotations()[RequeueAnnotation] != now.Format(time.RFC3339) {
		t.Fatalf("w1 active=%v annotations=%v, want inactive and marked", active(t, w1), w1.GetAnnotations())
	}
	if w2 := getWorkload(t, d, "w2"); w2.GetAnnotations()[RequeueAnnotation] != "" {
		t.Fatal("marked a Workload someone else switched off")
	}
}

func TestReactivateReclaimed(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	mark := map[string]any{RequeueAnnotation: now.Add(-2 * time.Second).Format(time.RFC3339)}
	old := map[string]any{RequeueAnnotation: now.Add(-2 * requeueTimeout).Format(time.RFC3339)}
	evicted := map[string]any{"type": "Evicted", "status": "True", "reason": "Deactivated"}
	d := workloadDyn(
		workload("evicted", "j1", false, mark, evicted),
		workload("waiting", "j2", false, mark),
		workload("stuck", "j3", false, old),
		workload("admin", "j4", false, nil, evicted),
		workload("on", "j5", true, mark),
	)
	if err := reactivateReclaimed(context.Background(), d, reclaimTeams, now); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"evicted": true, "waiting": false, "stuck": true, "admin": false, "on": true} {
		w := getWorkload(t, d, name)
		if active(t, w) != want {
			t.Errorf("%s active=%v, want %v", name, active(t, w), want)
		}
		_, marked := w.GetAnnotations()[RequeueAnnotation]
		if marked != (name == "waiting") {
			t.Errorf("%s still marked=%v", name, marked)
		}
	}
}
