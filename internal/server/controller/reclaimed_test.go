package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

// reclaimTeams is the tenancy config the tests mark under.
var reclaimTeams = []string{"team-a"}

func reclaimPod(name, uid, node string, conds ...corev1.PodCondition) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: name, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Conditions: conds},
	}
}

func countPatches(c *fake.Clientset) *int {
	n := 0
	c.PrependReactor("patch", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		n++
		return false, nil, nil
	})
	return &n
}

func hasReclaimed(t *testing.T, c *fake.Clientset, name string) bool {
	t.Helper()
	p, err := c.CoreV1().Pods("team-a").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, cond := range p.Status.Conditions {
		if cond.Type == ReclaimedCondition && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func TestMarkReclaimed(t *testing.T) {
	c := fake.NewSimpleClientset(
		reclaimPod("ok", "u1", "n1", corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionTrue}),
		reclaimPod("other-node", "u2", "n2"),
		reclaimPod("bad-uid", "u3", "n1"),
		reclaimPod("no-uid", "u4", "n1"),
	)
	patches := countPatches(c)
	pods := []joinproto.PodRef{
		{Namespace: "team-a", Name: "ok", UID: "u1"},
		{Namespace: "team-a", Name: "other-node", UID: "u2"},
		{Namespace: "team-a", Name: "bad-uid", UID: "nope"},
		{Namespace: "team-a", Name: "no-uid", UID: ""},
		{Namespace: "team-a", Name: "missing", UID: "u5"},
	}
	n, err := MarkReclaimed(context.Background(), c, "n1", reclaimTeams, pods)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("got %v, want %v", n, 1)
	}
	if *patches != 1 {
		t.Fatalf("got %v, want %v", *patches, 1)
	}
	if !hasReclaimed(t, c, "ok") {
		t.Fatal("ok not marked")
	}
	for _, name := range []string{"other-node", "bad-uid", "no-uid"} {
		if hasReclaimed(t, c, name) {
			t.Fatalf("%s marked", name)
		}
	}
	// The other conditions stay.
	p, _ := c.CoreV1().Pods("team-a").Get(context.Background(), "ok", metav1.GetOptions{})
	if len(p.Status.Conditions) != 2 {
		t.Fatalf("conditions %v", p.Status.Conditions)
	}
	for _, cond := range p.Status.Conditions {
		if cond.Type == ReclaimedCondition {
			if cond.Reason != "Reclaimed" {
				t.Fatalf("got %v, want %v", cond.Reason, "Reclaimed")
			}
			if cond.Message != "reclaimed by the machine's owner" {
				t.Fatalf("got %v, want %v", cond.Message, "reclaimed by the machine's owner")
			}
			if cond.LastTransitionTime.IsZero() {
				t.Fatal("no transition time")
			}
		}
	}
}

func TestMarkReclaimedIdempotent(t *testing.T) {
	old := metav1.NewTime(time.Now().Add(-time.Second))
	c := fake.NewSimpleClientset(reclaimPod("ok", "u1", "n1", corev1.PodCondition{
		Type: ReclaimedCondition, Status: corev1.ConditionTrue, LastTransitionTime: old,
	}))
	patches := countPatches(c)
	n, err := MarkReclaimed(context.Background(), c, "n1", reclaimTeams, []joinproto.PodRef{{Namespace: "team-a", Name: "ok", UID: "u1"}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("got %v, want %v", n, 0)
	}
	if *patches != 0 {
		t.Fatalf("got %v, want %v", *patches, 0)
	}
}

func TestMarkReclaimedMarksAgainOnlyOnce(t *testing.T) {
	c := fake.NewSimpleClientset(reclaimPod("ok", "u1", "n1"))
	patches := countPatches(c)
	ref := []joinproto.PodRef{{Namespace: "team-a", Name: "ok", UID: "u1"}}
	for range 3 {
		_, err := MarkReclaimed(context.Background(), c, "n1", reclaimTeams, ref)
		if err != nil {
			t.Fatal(err)
		}
	}
	if *patches != 1 {
		t.Fatalf("got %v, want %v", *patches, 1)
	}
}

func TestMarkReclaimedDeadline(t *testing.T) {
	c := fake.NewSimpleClientset(reclaimPod("ok", "u1", "n1"))
	c.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		time.Sleep(200 * time.Millisecond)
		return false, nil, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := MarkReclaimed(ctx, c, "n1", reclaimTeams, []joinproto.PodRef{{Namespace: "team-a", Name: "ok", UID: "u1"}})
	if err == nil {
		t.Fatal("want an error")
	}
}

// A request that ends stops the marking.
func TestOnReclaimStopsWithRequest(t *testing.T) {
	c := fake.NewSimpleClientset(reclaimPod("p", "u1", "n1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	OnReclaim(c, nil, reclaimTeams)(ctx, agentapi.Seen{
		Report:      joinproto.Report{Reclaimed: []joinproto.PodRef{{Namespace: "team-a", Name: "p", UID: "u1"}}},
		At:          time.Now(),
		Incarnation: enrol.Incarnation{NodeName: "n1"},
	})
	if hasReclaimed(t, c, "p") {
		t.Fatal("marked a pod after the request ended")
	}
}

func TestOnReclaimMarks(t *testing.T) {
	c := fake.NewSimpleClientset(reclaimPod("p", "u1", "n1"))
	OnReclaim(c, nil, reclaimTeams)(context.Background(), agentapi.Seen{
		Report:      joinproto.Report{Reclaimed: []joinproto.PodRef{{Namespace: "team-a", Name: "p", UID: "u1"}}},
		At:          time.Now(),
		Incarnation: enrol.Incarnation{NodeName: "n1"},
	})
	if !hasReclaimed(t, c, "p") {
		t.Fatal("pod not marked")
	}
}

// A pod outside the teams' namespaces is never marked, even on the node and
// with the right UID, so an agent cannot mark system pods.
func TestMarkReclaimedOnlyTenantPods(t *testing.T) {
	sys := reclaimPod("coredns", "u9", "n1")
	sys.Namespace = "kube-system"
	c := fake.NewSimpleClientset(sys, reclaimPod("ok", "u1", "n1"))
	patches := countPatches(c)
	n, err := MarkReclaimed(context.Background(), c, "n1", reclaimTeams, []joinproto.PodRef{
		{Namespace: "kube-system", Name: "coredns", UID: "u9"},
		{Namespace: "team-a", Name: "ok", UID: "u1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || *patches != 1 {
		t.Fatalf("marked %d with %d patches, want only the tenant pod", n, *patches)
	}
	p, err := c.CoreV1().Pods("kube-system").Get(context.Background(), "coredns", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Status.Conditions) != 0 {
		t.Fatalf("kube-system pod got conditions %v", p.Status.Conditions)
	}
}
