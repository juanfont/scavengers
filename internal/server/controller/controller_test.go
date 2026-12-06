package controller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/enrol"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	listerscoordinationv1 "k8s.io/client-go/listers/coordination/v1"
	listerscorev1 "k8s.io/client-go/listers/core/v1"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

type fakeStore struct {
	mu       sync.Mutex
	incs     map[string]enrol.Incarnation
	machines map[string]enrol.Machine
}

func (s *fakeStore) IncarnationByNode(_ context.Context, name string) (enrol.Incarnation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incs[name]
	if !ok {
		return enrol.Incarnation{}, enrol.ErrNotFound
	}
	return inc, nil
}

func (s *fakeStore) Machine(_ context.Context, id string) (enrol.Machine, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.machines[id]
	if !ok {
		return enrol.Machine{}, enrol.ErrNotFound
	}
	return m, nil
}

type fakeReports struct {
	mu      sync.Mutex
	started time.Time
	seen    map[string]agentapi.Seen
	changed chan struct{}
}

func (r *fakeReports) Get(id string) (agentapi.Seen, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.seen[id]
	return s, ok
}

func (r *fakeReports) Started() time.Time       { return r.started }
func (r *fakeReports) Changed() <-chan struct{} { return r.changed }

type harness struct {
	t       *testing.T
	c       *Controller
	kube    *fake.Clientset
	dyn     *dynamicfake.FakeDynamicClient
	nodes   cache.Indexer
	leases  cache.Indexer
	store   *fakeStore
	reports *fakeReports
	now     time.Time
}

func newHarness(t *testing.T) *harness {
	h := &harness{
		t:       t,
		kube:    fake.NewClientset(),
		dyn:     fakeDyn(),
		nodes:   cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}),
		leases:  cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}),
		store:   &fakeStore{incs: map[string]enrol.Incarnation{}, machines: map[string]enrol.Machine{}},
		reports: &fakeReports{started: t0, seen: map[string]agentapi.Seen{}, changed: make(chan struct{}, 1)},
		now:     t0,
	}
	h.c = &Controller{
		Kube:    h.kube,
		Dynamic: h.dyn,
		Store:   h.store,
		Reports: h.reports,
		Teams:   teams,
		Classes: classes,
		Now:     func() time.Time { return h.now },
	}
	h.c.nodes = listerscorev1.NewNodeLister(h.nodes)
	h.c.leases = listerscoordinationv1.NewLeaseLister(h.leases)
	return h
}

// addMachine joins a machine on node name that lends to team, unless a later
// change says otherwise. Its report and Lease are fresh at h.now.
func (h *harness) addMachine(name, team string, taints ...corev1.Taint) {
	ctx := context.Background()
	approved := h.now
	inc := enrol.Incarnation{
		ID: "inc-" + name, MachineID: "m-" + name, NodeName: name,
		State: enrol.StateActive, ApprovedAt: &approved, Class: classes[0],
	}
	h.store.incs[name] = inc
	h.store.machines[inc.MachineID] = enrol.Machine{
		ID: inc.MachineID, OwnerEmail: name + "@example.com", Class: classes[0], Team: team,
		State: enrol.StateActive, NodeName: name,
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.NodeSpec{Taints: taints},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("8"),
				corev1.ResourceMemory: resource.MustParse("16Gi"),
			},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	if _, err := h.kube.CoreV1().Nodes().Create(ctx, node, metav1.CreateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	h.report(name, "lending")
	h.renew(name)
	h.sync()
}

func (h *harness) report(node, phase string) {
	h.reports.mu.Lock()
	defer h.reports.mu.Unlock()
	inc := h.store.incs[node]
	h.reports.seen[inc.ID] = agentapi.Seen{
		Report:      joinproto.Report{NodeName: node, Phase: phase, GPUs: 1},
		At:          h.now,
		Incarnation: inc,
	}
}

func (h *harness) renew(node string) {
	renew := metav1.NewMicroTime(h.now)
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: node, Namespace: leaseNamespace},
		Spec:       coordinationv1.LeaseSpec{RenewTime: &renew},
	}
	if err := h.leases.Update(lease); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) setReady(node string, ready corev1.ConditionStatus) {
	n := h.node(node)
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: ready}}
	if _, err := h.kube.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	h.sync()
}

// sync copies the Nodes from the fake API server into the lister.
func (h *harness) sync() {
	list, err := h.kube.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		h.t.Fatal(err)
	}
	for i := range list.Items {
		if err := h.nodes.Update(&list.Items[i]); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *harness) node(name string) *corev1.Node {
	n, err := h.kube.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

// at reconciles once at t0 plus d.
func (h *harness) at(d time.Duration) {
	h.t.Helper()
	h.now = t0.Add(d)
	if err := h.c.reconcile(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.sync()
}

func (h *harness) held(node string) bool {
	return slices.ContainsFunc(h.node(node).Spec.Taints, isHeld)
}

// applies counts the ClusterQueue applies so far.
func (h *harness) applies() int {
	n := 0
	for _, a := range h.dyn.Actions() {
		if a.GetVerb() == "patch" && a.GetResource() == clusterQueueGVR {
			n++
		}
	}
	return n
}

// nodeWrites lists the writes to Nodes so far, as verb and node name.
func (h *harness) nodeWrites() []string {
	var w []string
	for _, a := range h.kube.Actions() {
		if a.GetResource().Resource != "nodes" {
			continue
		}
		switch a.GetVerb() {
		case "update":
			w = append(w, "update "+a.(k8stesting.UpdateAction).GetObject().(*corev1.Node).Name)
		case "patch":
			w = append(w, "patch "+a.(k8stesting.PatchAction).GetName())
		}
	}
	return w
}

// gpuQuota is the nominal GPU quota of team for class in the applied
// ClusterQueue.
func (h *harness) gpuQuota(team, class string) string {
	h.t.Helper()
	o, err := h.dyn.Tracker().Get(clusterQueueGVR, "", team)
	if err != nil {
		h.t.Fatal(err)
	}
	u := o.(*unstructured.Unstructured)
	groups, _, _ := unstructured.NestedSlice(u.Object, "spec", "resourceGroups")
	for _, f := range groups[0].(map[string]any)["flavors"].([]any) {
		fm := f.(map[string]any)
		if fm["name"] != class {
			continue
		}
		for _, r := range fm["resources"].([]any) {
			rm := r.(map[string]any)
			if rm["name"] == "nvidia.com/gpu" {
				return rm["nominalQuota"].(string)
			}
		}
	}
	h.t.Fatalf("no %s flavor in %s", class, team)
	return ""
}

func TestWarmupLeavesQuota(t *testing.T) {
	h := newHarness(t)
	h.addMachine("n1", "team-a")
	h.addMachine("n2", "team-a")
	h.report("n2", "owner-held")
	writes := len(h.nodeWrites())

	h.at(14 * time.Second)
	if n := h.applies(); n != 0 {
		t.Fatalf("applied %d ClusterQueues during the warm-up", n)
	}
	if w := h.nodeWrites(); len(w) != writes {
		t.Fatalf("wrote nodes during the warm-up: %v", w[writes:])
	}

	h.report("n1", "lending")
	h.renew("n1")
	h.report("n2", "owner-held")
	h.at(15 * time.Second)
	if n := h.applies(); n != len(teams) {
		t.Fatalf("applied %d ClusterQueues after the warm-up, want %d", n, len(teams))
	}
	if q := h.gpuQuota("team-a", classes[0]); q != "1" {
		t.Fatalf("team-a quota %s, want 1", q)
	}
	if !h.held("n2") {
		t.Fatal("owner-held node not tainted after the warm-up")
	}

	// Nothing changed, so nothing is applied again until the full re-apply.
	h.report("n1", "lending")
	h.renew("n1")
	h.at(17 * time.Second)
	if n := h.applies(); n != len(teams) {
		t.Fatalf("applied again without a change: %d", n)
	}
	h.report("n1", "lending")
	h.renew("n1")
	h.at(15*time.Second + reapplyEvery)
	if n := h.applies(); n != 2*len(teams) {
		t.Fatalf("no full re-apply after %s: %d", reapplyEvery, n)
	}
}

func TestHeldTaint(t *testing.T) {
	other := corev1.Taint{Key: "example.com/other", Value: "x", Effect: corev1.TaintEffectNoSchedule}
	pending := corev1.Taint{Key: joinproto.PendingTaint, Effect: corev1.TaintEffectNoSchedule}

	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("lends", "team-a")
	h.addMachine("owner", "team-a", other, pending)
	h.addMachine("quarantined", "team-a")
	h.addMachine("stale", "team-a")
	h.addMachine("notready", "team-a")
	foreign := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "foreign"}}
	if _, err := h.kube.CoreV1().Nodes().Create(context.Background(), foreign, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	h.sync()

	h.now = t0.Add(2 * time.Minute)
	for _, n := range []string{"lends", "owner", "quarantined", "notready"} {
		h.renew(n)
	}
	h.renew("stale")
	h.report("lends", "lending")
	h.report("owner", "owner-held")
	h.report("quarantined", "quarantined")
	h.report("notready", "lending")
	h.setReady("notready", corev1.ConditionFalse)
	h.at(2 * time.Minute)

	for node, want := range map[string]bool{
		"lends": false, "owner": true, "quarantined": true, "stale": true, "notready": true, "foreign": false,
	} {
		if got := h.held(node); got != want {
			t.Errorf("%s held = %v, want %v", node, got, want)
		}
	}
	taints := h.node("owner").Spec.Taints
	if !slices.Contains(taints, other) || !slices.ContainsFunc(taints, isPendingTaint) {
		t.Fatalf("other taints lost: %v", taints)
	}
	if m := h.node("lends").Annotations; m[AnnotationMachine] != "m-lends" || m[AnnotationOwner] != "lends@example.com" {
		t.Fatalf("annotations %v", m)
	}
	for _, w := range h.nodeWrites() {
		if w == "update foreign" || w == "patch foreign" {
			t.Fatalf("touched a node with no incarnation: %s", w)
		}
	}

	// Everything returns.
	h.now = t0.Add(3 * time.Minute)
	for _, n := range []string{"lends", "owner", "quarantined", "stale", "notready"} {
		h.report(n, "lending")
		h.renew(n)
	}
	h.setReady("notready", corev1.ConditionTrue)
	h.at(3 * time.Minute)
	for _, n := range []string{"lends", "owner", "quarantined", "stale", "notready"} {
		if h.held(n) {
			t.Errorf("%s still held", n)
		}
	}
	taints = h.node("owner").Spec.Taints
	if !slices.Contains(taints, other) || !slices.ContainsFunc(taints, isPendingTaint) {
		t.Fatalf("other taints lost on removal: %v", taints)
	}
	if q := h.gpuQuota("team-a", classes[0]); q != "5" {
		t.Fatalf("team-a quota %s, want 5", q)
	}

	// Annotations are set once, and an unchanged node is not written.
	after := len(h.nodeWrites())
	h.at(3*time.Minute + 2*time.Second)
	if w := h.nodeWrites(); len(w) != after {
		t.Fatalf("wrote unchanged nodes: %v", w[after:])
	}
}

func TestNoTeamLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "")
	h.at(time.Minute)
	for _, team := range teams {
		for _, class := range classes {
			if q := h.gpuQuota(team.Name, class); q != "0" {
				t.Fatalf("%s %s quota %s with no team lending", team.Name, class, q)
			}
		}
	}
	if !h.held("n1") {
		t.Fatal("node of a machine with no team not tainted")
	}
}

func TestClassNotConfiguredLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	inc := h.store.incs["n1"]
	inc.Class = "h100-80g"
	h.store.incs["n1"] = inc
	h.at(time.Minute)
	for _, class := range classes {
		if q := h.gpuQuota("team-a", class); q != "0" {
			t.Fatalf("team-a %s quota %s from an unknown class", class, q)
		}
	}
	if !h.held("n1") {
		t.Fatal("node of an unknown class not tainted")
	}
}

func TestUnreconciledWorkLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	// After a long silence the agent reports lending with this hold until it
	// has reconciled.
	inc := h.store.incs["n1"]
	h.reports.mu.Lock()
	h.reports.seen[inc.ID] = agentapi.Seen{
		Report:      joinproto.Report{NodeName: "n1", Phase: "lending", Holds: []string{"unreconciled-work"}, GPUs: 1},
		At:          h.now,
		Incarnation: inc,
	}
	h.reports.mu.Unlock()
	h.renew("n1")
	h.at(time.Minute)
	if q := h.gpuQuota("team-a", classes[0]); q != "0" {
		t.Fatalf("quota %s from a machine with unreconciled work", q)
	}
	if !h.held("n1") {
		t.Fatal("node with unreconciled work not tainted")
	}
}

func TestRetiredSinceReportLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	// The report was stored while active. The store now says retired.
	inc := h.store.incs["n1"]
	inc.MachineRetired = true
	h.store.incs["n1"] = inc
	h.at(time.Minute)
	if q := h.gpuQuota("team-a", classes[0]); q != "0" {
		t.Fatalf("quota %s from a retired machine", q)
	}
	if h.held("n1") {
		t.Fatal("tainted the node of a retired incarnation")
	}
}

func TestHoldErrorKeepsHold(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	hold, holdErr := true, error(nil)
	h.c.HoldFunc = func(context.Context) (bool, error) { return hold, holdErr }
	h.at(time.Minute)
	stop := func() string {
		o, err := h.dyn.Tracker().Get(clusterQueueGVR, "", "team-a")
		if err != nil {
			t.Fatal(err)
		}
		s, _, _ := unstructured.NestedString(o.(*unstructured.Unstructured).Object, "spec", "stopPolicy")
		return s
	}
	if s := stop(); s != "Hold" {
		t.Fatalf("stopPolicy %s, want Hold", s)
	}
	hold, holdErr = false, errors.New("database locked")
	h.at(time.Minute + reapplyEvery)
	if s := stop(); s != "Hold" {
		t.Fatalf("stopPolicy %s after a read error, want Hold", s)
	}
	holdErr = nil
	h.at(time.Minute + reapplyEvery + 2*time.Second)
	if s := stop(); s != "None" {
		t.Fatalf("stopPolicy %s after the hold cleared, want None", s)
	}
}

func TestStoreErrorAppliesNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	h.c.Store = errStore{}
	if err := h.c.reconcile(context.Background()); err == nil {
		t.Fatal("no error from a failing store")
	}
	if n := h.applies(); n != 0 {
		t.Fatalf("applied %d ClusterQueues on a store error", n)
	}
}

type errStore struct{}

func (errStore) IncarnationByNode(context.Context, string) (enrol.Incarnation, error) {
	return enrol.Incarnation{}, errors.New("database locked")
}

func (errStore) Machine(context.Context, string) (enrol.Machine, error) {
	return enrol.Machine{}, errors.New("database locked")
}

func TestRunReconcilesOnReport(t *testing.T) {
	h := newHarness(t)
	passes := make(chan struct{}, 10)
	c := &Controller{
		Kube:       h.kube,
		Dynamic:    h.dyn,
		Store:      h.store,
		Reports:    h.reports,
		Teams:      teams,
		Classes:    classes,
		Now:        func() time.Time { return t0.Add(time.Minute) },
		Interval:   time.Hour,
		reconciled: func() { passes <- struct{}{} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	wait := func(what string) {
		t.Helper()
		select {
		case <-passes:
		case <-time.After(5 * time.Second):
			t.Fatalf("no reconcile %s", what)
		}
	}
	wait("at start")
	if n := h.applies(); n != len(teams) {
		t.Fatalf("applied %d ClusterQueues at start, want %d", n, len(teams))
	}
	h.reports.changed <- struct{}{}
	wait("on a report")
}

func isPendingTaint(t corev1.Taint) bool { return t.Key == joinproto.PendingTaint }

func TestHoldUnknownAppliesNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	h.report("n1", "owner-held")
	holdErr := errors.New("database locked")
	h.c.HoldFunc = func(context.Context) (bool, error) { return true, holdErr }
	h.at(time.Minute)
	if n := h.applies(); n != 0 {
		t.Fatalf("applied %d ClusterQueues without knowing the hold", n)
	}
	if !h.held("n1") {
		t.Fatal("taints wait on the hold read")
	}
	holdErr = nil
	h.report("n1", "owner-held")
	h.at(time.Minute + 2*time.Second)
	if n := h.applies(); n != len(teams) {
		t.Fatalf("applied %d ClusterQueues once the hold is known, want %d", n, len(teams))
	}
	o, err := h.dyn.Tracker().Get(clusterQueueGVR, "", "team-a")
	if err != nil {
		t.Fatal(err)
	}
	if s, _, _ := unstructured.NestedString(o.(*unstructured.Unstructured).Object, "spec", "stopPolicy"); s != "Hold" {
		t.Fatalf("stopPolicy %s, want Hold", s)
	}
}

func TestMissingMachineSkipsNode(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	h.addMachine("gone", "team-a")
	delete(h.store.machines, "m-gone")
	h.at(time.Minute)
	if q := h.gpuQuota("team-a", classes[0]); q != "1" {
		t.Fatalf("team-a quota %s, want 1", q)
	}
	if h.held("gone") {
		t.Fatal("tainted a node whose machine is missing")
	}
	for _, w := range h.nodeWrites() {
		if w == "update gone" || w == "patch gone" {
			t.Fatalf("wrote a node whose machine is missing: %s", w)
		}
	}
}

func TestMissingLeaseLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.now = t0.Add(time.Minute)
	h.addMachine("n1", "team-a")
	if err := h.leases.Delete(&coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "n1", Namespace: leaseNamespace},
	}); err != nil {
		t.Fatal(err)
	}
	h.at(time.Minute)
	if q := h.gpuQuota("team-a", classes[0]); q != "0" {
		t.Fatalf("quota %s from a node with no lease", q)
	}
	if !h.held("n1") {
		t.Fatal("node with no lease not tainted")
	}
}
