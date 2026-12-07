package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/enrol"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func pod(name, node string, phase corev1.PodPhase, deleting bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "team-a", UID: k8stypes.UID("uid-" + name)},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: phase},
	}
	if deleting {
		now := metav1.Now()
		p.DeletionTimestamp = &now
		p.Finalizers = []string{"example.com/keep"}
	}
	return p
}

func seenOn(node, machine string) agentapi.Seen {
	return agentapi.Seen{
		Report:      joinproto.Report{NodeName: node},
		Incarnation: enrol.Incarnation{ID: "inc-" + node, MachineID: machine, NodeName: node},
	}
}

func machineStore(ms ...enrol.Machine) *fakeStore {
	s := &fakeStore{incs: map[string]enrol.Incarnation{}, machines: map[string]enrol.Machine{}}
	for _, m := range ms {
		s.machines[m.ID] = m
	}
	return s
}

// A held machine's answer carries the hold and the UIDs of every pod bound
// to its node, in any phase, a pod being deleted included.
func TestAnswerHeldMachine(t *testing.T) {
	kube := fake.NewClientset(
		pod("running", "n1", corev1.PodRunning, false),
		pod("done", "n1", corev1.PodSucceeded, false),
		pod("going", "n1", corev1.PodRunning, true),
		pod("elsewhere", "n2", corev1.PodRunning, false),
	)
	store := machineStore(enrol.Machine{ID: "m1", AdminHold: true, AdminNote: "disk swap"})
	ans, err := Answers(store, kube, nil)(context.Background(), seenOn("n1", "m1"))
	if err != nil {
		t.Fatal(err)
	}
	if !ans.AdminHold || ans.AdminNote != "disk swap" {
		t.Fatalf("answer %+v, want the admin hold", ans)
	}
	slices.Sort(ans.LivePods)
	if want := []string{"uid-done", "uid-going", "uid-running"}; !slices.Equal(ans.LivePods, want) {
		t.Fatalf("LivePods %v, want %v", ans.LivePods, want)
	}
	var selector string
	for _, a := range kube.Actions() {
		if l, ok := a.(k8stesting.ListAction); ok && a.GetResource().Resource == "pods" {
			selector = l.GetListRestrictions().Fields.String()
			if a.GetNamespace() != "" {
				t.Errorf("listed pods in namespace %q, want all", a.GetNamespace())
			}
		}
	}
	if selector != "spec.nodeName=n1" {
		t.Fatalf("field selector %q", selector)
	}
}

// No pods bound is an empty list, not nil, so the agent can tell it from a
// failed list.
func TestAnswerNoPods(t *testing.T) {
	ans, err := Answers(machineStore(enrol.Machine{ID: "m1"}), fake.NewClientset(), nil)(context.Background(), seenOn("n1", "m1"))
	if err != nil {
		t.Fatal(err)
	}
	if ans.AdminHold || ans.LivePods == nil || len(ans.LivePods) != 0 {
		t.Fatalf("answer %+v, want no hold and an empty LivePods", ans)
	}
}

// A failed pod list gives nil LivePods, so the agent kills nothing. The admin
// hold is still answered.
func TestAnswerListError(t *testing.T) {
	kube := fake.NewClientset(pod("running", "n1", corev1.PodRunning, false))
	kube.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api server down")
	})
	store := machineStore(enrol.Machine{ID: "m1", AdminHold: true, AdminNote: "x"})
	ans, err := Answers(store, kube, nil)(context.Background(), seenOn("n1", "m1"))
	if err != nil {
		t.Fatal(err)
	}
	if ans.LivePods != nil || !ans.AdminHold {
		t.Fatalf("answer %+v, want nil LivePods and the hold", ans)
	}
}

// A machine that cannot be read is an error, never "not held".
func TestAnswerStoreError(t *testing.T) {
	if _, err := Answers(errStore{}, fake.NewClientset(), nil)(context.Background(), seenOn("n1", "m1")); err == nil {
		t.Fatal("no error from a failing store")
	}
}

// An update is offered only to a machine asked to run the version the server
// carries, while it reports an older one.
func TestAnswerOffersUpdate(t *testing.T) {
	rel := &agentapi.Release{Version: "v0.2.0", SHA256: "abc"}
	cases := []struct {
		name, desired, running string
		rel                    *agentapi.Release
		want                   bool
	}{
		{"asked, older", "v0.2.0", "v0.1.0", rel, true},
		{"asked, dev build", "v0.2.0", "dev-123", rel, false},
		{"asked, prerelease", "v0.2.0", "v0.3.0-rc1", rel, false},
		{"not asked", "", "v0.1.0", rel, false},
		{"asked for another", "v0.3.0", "v0.1.0", rel, false},
		{"already there", "v0.2.0", "v0.2.0", rel, false},
		{"newer than offered", "v0.2.0", "v0.2.1", rel, false},
		{"nothing carried", "v0.2.0", "v0.1.0", nil, false},
	}
	for _, c := range cases {
		store := machineStore(enrol.Machine{ID: "m1", DesiredVersion: c.desired})
		seen := seenOn("n1", "m1")
		seen.Report.Version = c.running
		ans, err := Answers(store, fake.NewClientset(), c.rel)(context.Background(), seen)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.want && (ans.Update == nil || *ans.Update != joinproto.AgentUpdate{Version: "v0.2.0", SHA256: "abc"}):
			t.Errorf("%s: update %+v, want v0.2.0", c.name, ans.Update)
		case !c.want && ans.Update != nil:
			t.Errorf("%s: update %+v, want none", c.name, ans.Update)
		}
	}
}
