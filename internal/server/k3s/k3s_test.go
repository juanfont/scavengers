package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/juanfont/scavengers/deploy"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/tailnet"
)

const caHash = "K10f3c2a7c0ffee"

// fakeRunner stands in for the k3s binary.
type fakeRunner struct {
	mu        sync.Mutex
	calls     [][]string
	n         int
	createOut string // when set, what "token create" prints
	deleteErr error
}

func (f *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	switch {
	case len(args) >= 2 && args[0] == "token" && args[1] == "create":
		if f.createOut != "" {
			return []byte(f.createOut), nil
		}
		f.n++
		return fmt.Appendf(nil, "%s::tok%03d.0123456789abcdef\n", caHash, f.n), nil
	case len(args) == 3 && args[0] == "token" && args[1] == "delete":
		return nil, f.deleteErr
	}
	return nil, fmt.Errorf("unexpected k3s call %v", args)
}

func (f *fakeRunner) deleted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for _, c := range f.calls {
		if len(c) == 3 && c[0] == "token" && c[1] == "delete" {
			ids = append(ids, c[2])
		}
	}
	return ids
}

type harness struct {
	path    string
	db      *database.Database
	store   *enrol.Store
	runner  *fakeRunner
	tokens  *Tokens
	client  *fake.Clientset
	tailnet *fakeTailnet
}

// fakeTailnet stands in for Headscale: it mints single use keys, lets a node
// register with an unused, unrevoked key under any hostname, and expires nodes.
type fakeTailnet struct {
	mu    sync.Mutex
	n     uint64
	keys  map[string]*fakeKey
	nodes []*fakeTSNode
}

type fakeKey struct {
	id            uint64
	used, revoked bool
}

type fakeTSNode struct {
	hostname string
	keyID    uint64
	expired  bool
	// hidden is a registration Headscale committed but has not put in its
	// NodeStore yet: listing nodes does not show it.
	hidden bool
}

func (f *fakeTailnet) NodeKeyID(context.Context, bool, []string, time.Duration) (string, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	key := fmt.Sprintf("hskey-auth-%d", f.n)
	f.keys[key] = &fakeKey{id: f.n}
	return key, f.n, nil
}

// register is a node joining the tailnet with key, reporting hostname.
func (f *fakeTailnet) register(key, hostname string) error {
	return f.registerAs(key, hostname, false)
}

// registerLate claims key like register, but the node stays out of listings
// until land is called, as in the window between Headscale's commit and its
// NodeStore update.
func (f *fakeTailnet) registerLate(key, hostname string) error {
	return f.registerAs(key, hostname, true)
}

func (f *fakeTailnet) land() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		n.hidden = false
	}
}

func (f *fakeTailnet) registerAs(key, hostname string, hidden bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[key]
	switch {
	case !ok:
		return errors.New("unknown key")
	case k.revoked:
		return errors.New("key revoked")
	case k.used:
		return errors.New("key used")
	}
	k.used = true
	f.nodes = append(f.nodes, &fakeTSNode{hostname: hostname, keyID: k.id, hidden: hidden})
	return nil
}

func (f *fakeTailnet) RevokeKey(_ context.Context, keyID uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys {
		if k.id == keyID {
			k.revoked = true
		}
	}
	return nil
}

func (f *fakeTailnet) ExpireNodesByKey(_ context.Context, keyID uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		if n.keyID == keyID && !n.hidden {
			n.expired = true
		}
	}
	return nil
}

func (f *fakeTailnet) ExpireNode(_ context.Context, hostname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	found := false
	for _, n := range f.nodes {
		if n.hostname == hostname && !n.hidden {
			n.expired, found = true, true
		}
	}
	if !found {
		return fmt.Errorf("%w: %s", tailnet.ErrNodeNotFound, hostname)
	}
	return nil
}

// live reports whether a node that registered with key is on the tailnet.
func (f *fakeTailnet) live(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.keys[key]
	for _, n := range f.nodes {
		if k != nil && n.keyID == k.id && !n.expired {
			return true
		}
	}
	return false
}

// The tailnet settle delay is off in this package's tests, but where a test
// sets it.
func TestMain(m *testing.M) {
	enrol.TailnetSettle = 0
	os.Exit(m.Run())
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		path:    filepath.Join(t.TempDir(), "test.db"),
		runner:  &fakeRunner{},
		client:  fake.NewClientset(),
		tailnet: &fakeTailnet{keys: map[string]*fakeKey{}},
	}
	h.tokens = &Tokens{Runner: h.runner}
	h.open(t)
	return h
}

// open opens the database at h.path with a fresh store, as a restarted server would.
func (h *harness) open(t *testing.T) {
	t.Helper()
	db, err := database.New(h.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h.db = db
	h.store = enrol.New(db.DB(), enrol.Config{
		Keys:            h.tailnet,
		Bootstrap:       h.tokens,
		ServerTailnetIP: "100.64.0.1",
		Nodes:           &Nodes{Client: h.client},
		Tailnet:         h.tailnet,
		Tokens:          h.tokens,
		Classes:         []string{"rtx4090-24g"},
	})
}

// enrolled registers a machine and enrols it, returning the response.
func (h *harness) enrolled(t *testing.T) *joinproto.EnrolResponse {
	t.Helper()
	ctx := context.Background()
	_, token, err := h.store.CreateMachine(ctx, "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := joinproto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.store.Enrol(ctx, joinproto.EnrolRequest{Token: token, PublicKey: priv.PublicKey().Bytes(), Hostname: "gpu-box"})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (h *harness) addNode(t *testing.T, name string) {
	t.Helper()
	_, err := h.client.CoreV1().Nodes().Create(context.Background(),
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"kubernetes.io/hostname": name}}},
		metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) node(t *testing.T, name string) *corev1.Node {
	t.Helper()
	n, err := h.client.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (h *harness) tokenID(t *testing.T, node string) string {
	t.Helper()
	var id string
	if err := h.db.DB().Get(&id, "SELECT bootstrap_token_id FROM incarnations WHERE node_name = ?", node); err != nil {
		t.Fatal(err)
	}
	return id
}

// reconciles counts reconcile passes per node name.
type reconciles struct {
	mu sync.Mutex
	n  map[string]int
}

func (r *reconciles) hook(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n[name]++
}

func (r *reconciles) count(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[name]
}

// run starts a Binder over h and stops it when the test ends.
func (h *harness) run(t *testing.T, poll time.Duration) (*Binder, *reconciles) {
	t.Helper()
	rec := &reconciles{n: map[string]int{}}
	b := &Binder{
		Client:       h.client,
		Store:        h.store,
		Tokens:       h.tokens,
		PollInterval: poll,
		reconciled:   rec.hook,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Binder.Run: %v", err)
		}
	})
	return b, rec
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func wantPlacement(t *testing.T, n *corev1.Node, machineID, cidr string) {
	t.Helper()
	if got := n.Labels[LabelGPUClass]; got != "rtx4090-24g" {
		t.Errorf("label %s = %q", LabelGPUClass, got)
	}
	if got := n.Labels[LabelMachine]; got != machineID {
		t.Errorf("label %s = %q, want %q", LabelMachine, got, machineID)
	}
	if n.Spec.PodCIDR != cidr || !slices.Equal(n.Spec.PodCIDRs, []string{cidr}) {
		t.Errorf("pod range %q %v, want %q", n.Spec.PodCIDR, n.Spec.PodCIDRs, cidr)
	}
}

func labelled(n *corev1.Node) bool {
	_, a := n.Labels[LabelGPUClass]
	_, b := n.Labels[LabelMachine]
	return a || b
}

func TestApproveLabels(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	tokID := h.tokenID(t, resp.NodeName)
	if tokID != "tok001" {
		t.Fatalf("bootstrap token id %q, want tok001", tokID)
	}
	h.addNode(t, resp.NodeName)
	b, rec := h.run(t, time.Hour)

	// Pending: seen, but left alone, however often it is looked at.
	eventually(t, "the pending node to be reconciled", func() bool { return rec.count(resp.NodeName) >= 1 })
	b.Kick()
	eventually(t, "a second pass", func() bool { return rec.count(resp.NodeName) >= 2 })
	if n := h.node(t, resp.NodeName); labelled(n) || n.Spec.PodCIDR != "" {
		t.Fatalf("pending node was touched: labels %v pod range %q", n.Labels, n.Spec.PodCIDR)
	}
	if ids := h.runner.deleted(); len(ids) != 0 {
		t.Fatalf("bootstrap tokens deleted before approval: %v", ids)
	}

	inc, err := h.store.Approve(context.Background(), resp.MachineID)
	if err != nil {
		t.Fatal(err)
	}
	if inc.NodeName != resp.NodeName || inc.State != enrol.StateActive || inc.ApprovedAt == nil {
		t.Fatalf("approved incarnation %+v", inc)
	}
	b.Kick()
	eventually(t, "the token to be deleted", func() bool { return h.tokenID(t, resp.NodeName) == "" })

	wantPlacement(t, h.node(t, resp.NodeName), resp.MachineID, resp.PodCIDR)
	if ids := h.runner.deleted(); !slices.Equal(ids, []string{"tok001"}) {
		t.Fatalf("deleted tokens %v, want [tok001]", ids)
	}
	if got := h.node(t, resp.NodeName).Labels["kubernetes.io/hostname"]; got != resp.NodeName {
		t.Fatalf("apply dropped an existing label: %q", got)
	}

	// Later passes change nothing and delete no more tokens.
	before := rec.count(resp.NodeName)
	b.Kick()
	eventually(t, "another pass", func() bool { return rec.count(resp.NodeName) > before })
	if ids := h.runner.deleted(); len(ids) != 1 {
		t.Fatalf("deleted tokens %v after a later pass", ids)
	}
}

func TestTokenDeleteRetried(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	h.addNode(t, resp.NodeName)
	h.runner.mu.Lock()
	h.runner.deleteErr = errors.New("connection refused")
	h.runner.mu.Unlock()
	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	b, _ := h.run(t, time.Hour)

	eventually(t, "a failed delete", func() bool { return len(h.runner.deleted()) >= 1 })
	wantPlacement(t, h.node(t, resp.NodeName), resp.MachineID, resp.PodCIDR)
	if id := h.tokenID(t, resp.NodeName); id != "tok001" {
		t.Fatalf("token id cleared after a failed delete: %q", id)
	}

	h.runner.mu.Lock()
	h.runner.deleteErr = nil
	h.runner.mu.Unlock()
	b.Kick()
	eventually(t, "the token to be deleted", func() bool { return h.tokenID(t, resp.NodeName) == "" })
}

func TestPodRangeConflict(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	_, err := h.client.CoreV1().Nodes().Create(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: resp.NodeName},
		Spec:       corev1.NodeSpec{PodCIDR: "10.99.0.0/24", PodCIDRs: []string{"10.99.0.0/24"}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	_, rec := h.run(t, time.Hour)
	eventually(t, "a pass", func() bool { return rec.count(resp.NodeName) >= 1 })

	n := h.node(t, resp.NodeName)
	if labelled(n) || n.Spec.PodCIDR != "10.99.0.0/24" {
		t.Fatalf("node with a foreign pod range was changed: labels %v pod range %q", n.Labels, n.Spec.PodCIDR)
	}
	if ids := h.runner.deleted(); len(ids) != 0 {
		t.Fatalf("tokens deleted for an unlabelled node: %v", ids)
	}
}

func TestRetiredNodeDeleted(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	if _, err := h.db.DB().Exec("UPDATE incarnations SET state = 'retired' WHERE node_name = ?", resp.NodeName); err != nil {
		t.Fatal(err)
	}
	h.addNode(t, resp.NodeName)
	h.run(t, time.Hour)

	eventually(t, "the retired node to be deleted", func() bool {
		_, err := h.client.CoreV1().Nodes().Get(context.Background(), resp.NodeName, metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	})

	// It comes back, and goes again.
	h.addNode(t, resp.NodeName)
	eventually(t, "the returning node to be deleted", func() bool {
		_, err := h.client.CoreV1().Nodes().Get(context.Background(), resp.NodeName, metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	})
}

func TestUnknownNodeIgnored(t *testing.T) {
	h := newHarness(t)
	h.enrolled(t)
	names := []string{"control-plane", "scav-zzzzzzzz-1"}
	for _, name := range names {
		h.addNode(t, name)
	}
	h.client.ClearActions()
	b, rec := h.run(t, time.Hour)
	for _, name := range names {
		eventually(t, name+" to be reconciled", func() bool { return rec.count(name) >= 1 })
	}
	b.Kick()
	for _, name := range names {
		eventually(t, name+" to be reconciled again", func() bool { return rec.count(name) >= 2 })
	}

	for _, a := range h.client.Actions() {
		if v := a.GetVerb(); v != "list" && v != "watch" {
			t.Errorf("binder did %s on %s", v, a.GetResource().Resource)
		}
	}
	for _, name := range names {
		if n := h.node(t, name); labelled(n) {
			t.Errorf("unknown node %s labelled: %v", name, n.Labels)
		}
	}
}

// TestApprovalSurvivesRestart is Review Focus 2: the server restarts between
// enrolment and approval. A new store and Binder on the same database approve the
// pending incarnation, and the approval lands without any node event or kick.
func TestApprovalSurvivesRestart(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	h.addNode(t, resp.NodeName)

	// First life: the binder sees the node and leaves it alone.
	rec := &reconciles{n: map[string]int{}}
	first := &Binder{Client: h.client, Store: h.store, Tokens: h.tokens, PollInterval: time.Hour, reconciled: rec.hook}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- first.Run(ctx) }()
	eventually(t, "the first binder to see the node", func() bool { return rec.count(resp.NodeName) >= 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Close(); err != nil {
		t.Fatal(err)
	}

	// Second life: new database handle, new store, new binder.
	h.open(t)
	if id := h.tokenID(t, resp.NodeName); id != "tok001" {
		t.Fatalf("bootstrap token id after restart %q", id)
	}
	h.run(t, 20*time.Millisecond)
	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the token to be deleted", func() bool { return h.tokenID(t, resp.NodeName) == "" })
	wantPlacement(t, h.node(t, resp.NodeName), resp.MachineID, resp.PodCIDR)
	if ids := h.runner.deleted(); !slices.Equal(ids, []string{"tok001"}) {
		t.Fatalf("deleted tokens %v", ids)
	}
}

func TestCreateBootstrapToken(t *testing.T) {
	r := &fakeRunner{createOut: "WARN[0000] something noisy\n\n" + caHash + "::abc123.0123456789abcdef\n\n"}
	tok := &Tokens{Runner: r}
	token, id, err := tok.CreateBootstrapToken(context.Background(), 10*time.Minute, "scav enrol m1")
	if err != nil {
		t.Fatal(err)
	}
	if token != caHash+"::abc123.0123456789abcdef" || id != "abc123" {
		t.Fatalf("token %q id %q", token, id)
	}
	want := []string{"token", "create", "--ttl", "10m0s", "--description", "scav enrol m1"}
	if !slices.Equal(r.calls[0], want) {
		t.Fatalf("ran %v, want %v", r.calls[0], want)
	}

	for _, out := range []string{
		"",
		"\n\n",
		"abc123.0123456789abcdef\n",
		caHash + "::abc1230123456789abcdef\n",
		caHash + "::ab.0123456789abcdef\n",
		caHash + "::ABC123.0123456789abcdef\n",
		caHash + "::abc123.short\n",
		caHash + "::abc123.0123456789abcdef extra\n",
		"error: cluster unreachable\n",
	} {
		r := &fakeRunner{createOut: out}
		if out == "" {
			r.createOut = " "
		}
		_, _, err := (&Tokens{Runner: r}).CreateBootstrapToken(context.Background(), time.Minute, "x")
		if err == nil {
			t.Errorf("output %q parsed", out)
			continue
		}
		if strings.Contains(err.Error(), "0123456789abcdef") {
			t.Errorf("error leaks the secret: %v", err)
		}
	}
}

func TestDeleteBootstrapToken(t *testing.T) {
	r := &fakeRunner{}
	tok := &Tokens{Runner: r}
	if err := tok.DeleteBootstrapToken(context.Background(), "abc123"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"token", "delete", "abc123"}; !slices.Equal(r.calls[0], want) {
		t.Fatalf("ran %v", r.calls[0])
	}

	// A token already gone is not an error.
	r.deleteErr = errors.New(`k3s token delete: exit status 1: failed to delete bootstrap token "abc123": secrets "bootstrap-token-abc123" not found`)
	if err := tok.DeleteBootstrapToken(context.Background(), "abc123"); err != nil {
		t.Fatalf("deleting a missing token: %v", err)
	}
	r.deleteErr = errors.New("connection refused")
	if err := tok.DeleteBootstrapToken(context.Background(), "abc123"); err == nil {
		t.Fatal("a failed delete returned nil")
	}

	// Ids that are not k3s token ids never reach the binary.
	n := len(r.calls)
	for _, id := range []string{"", "--help", "abc", "abc123.secret", "ABC123"} {
		if err := tok.DeleteBootstrapToken(context.Background(), id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
	if len(r.calls) != n {
		t.Fatalf("bad ids reached k3s: %v", r.calls[n:])
	}
}

func TestBootstrapAdapter(t *testing.T) {
	var _ enrol.BootstrapTokens = (*Tokens)(nil)
}

// lastApply returns the body of the binder's most recent apply patch on node.
func (h *harness) lastApply(t *testing.T, node string) map[string]any {
	t.Helper()
	acts := h.client.Actions()
	for i := len(acts) - 1; i >= 0; i-- {
		p, ok := acts[i].(k8stesting.PatchAction)
		if !ok || p.GetPatchType() != types.ApplyPatchType || p.GetName() != node {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(p.GetPatch(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	t.Fatalf("no apply patch on %s", node)
	return nil
}

// After the first apply scav-server owns the pod range. A later apply that left
// it out would ask to remove it, which the API server refuses, so every apply
// carries it.
func TestRelabelKeepsPodRange(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	h.addNode(t, resp.NodeName)
	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	b, _ := h.run(t, time.Hour)
	eventually(t, "the node to be labelled", func() bool { return h.tokenID(t, resp.NodeName) == "" })

	n := h.node(t, resp.NodeName)
	delete(n.Labels, LabelMachine)
	if _, err := h.client.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	h.client.ClearActions()
	b.Kick()
	eventually(t, "the label to come back", func() bool { return h.node(t, resp.NodeName).Labels[LabelMachine] == resp.MachineID })

	body := h.lastApply(t, resp.NodeName)
	spec, _ := body["spec"].(map[string]any)
	if spec["podCIDR"] != resp.PodCIDR {
		t.Fatalf("relabel apply has spec %v, want podCIDR %s", body["spec"], resp.PodCIDR)
	}
	if cidrs, _ := spec["podCIDRs"].([]any); len(cidrs) != 1 || cidrs[0] != resp.PodCIDR {
		t.Fatalf("relabel apply has podCIDRs %v", spec["podCIDRs"])
	}
	wantPlacement(t, h.node(t, resp.NodeName), resp.MachineID, resp.PodCIDR)
}

// An incarnation whose machine is retired counts as retired, whatever its state.
func TestRetiredMachineNodeDeleted(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.DB().Exec("UPDATE machines SET retired_at = CURRENT_TIMESTAMP WHERE id = ?", resp.MachineID); err != nil {
		t.Fatal(err)
	}
	h.addNode(t, resp.NodeName)
	h.client.ClearActions()
	h.run(t, time.Hour)

	eventually(t, "the node to be deleted", func() bool {
		_, err := h.client.CoreV1().Nodes().Get(context.Background(), resp.NodeName, metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	})
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("node of a retired machine was patched: %v", a)
		}
	}
	if ids := h.runner.deleted(); len(ids) != 0 {
		t.Fatalf("tokens deleted for a retired machine: %v", ids)
	}
}

func TestDeleteBootstrapTokenErrors(t *testing.T) {
	r := &fakeRunner{}
	tok := &Tokens{Runner: r}
	for _, err := range []error{
		fmt.Errorf("k3s token delete: %w", exec.ErrNotFound),
		fmt.Errorf("k3s token delete: %w: %s", &exec.Error{Name: "k3s", Err: exec.ErrNotFound}, ""),
		errors.New(`k3s token delete: exit status 1: stat /etc/rancher/k3s/k3s.yaml: no such file or directory, kubeconfig not found`),
		errors.New(`k3s token delete: exit status 1: secrets "bootstrap-token-zzz999" not found`),
	} {
		r.deleteErr = err
		if got := tok.DeleteBootstrapToken(context.Background(), "abc123"); got == nil {
			t.Errorf("error %q taken as the token being gone", err)
		}
	}
	r.deleteErr = errors.New(`k3s token delete: exit status 1: failed to delete bootstrap token "abc123": secrets "bootstrap-token-abc123" not found`)
	if err := tok.DeleteBootstrapToken(context.Background(), "abc123"); err != nil {
		t.Fatalf("token already gone: %v", err)
	}
}

func (h *harness) incarnationID(t *testing.T, node string) string {
	t.Helper()
	inc, err := h.store.IncarnationByNode(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	return inc.ID
}

func (h *harness) gone(name string) func() bool {
	return func() bool {
		_, err := h.client.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	}
}

// TestRetiredReconnect is Review Focus 4: a retired install reconnects. Retiring
// deletes its Node and expires its tailnet node, found by the key it enrolled
// with though it reports another hostname. When a Node with the retired name
// shows up again, the binder deletes it, it gets no label, its key registers
// nothing, and its tailnet node stays expired. Another install that reports the
// retired name as its hostname stays on the tailnet.
func TestRetiredReconnect(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	resp := h.enrolled(t)
	if err := h.tailnet.register(resp.TailnetKey, "gpu-box"); err != nil {
		t.Fatal(err)
	}
	other := h.enrolled(t)
	if err := h.tailnet.register(other.TailnetKey, resp.NodeName); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Approve(ctx, resp.MachineID); err != nil {
		t.Fatal(err)
	}
	h.addNode(t, resp.NodeName)
	h.run(t, 20*time.Millisecond)
	eventually(t, "the node to be labelled", func() bool { return labelled(h.node(t, resp.NodeName)) })

	if err := h.store.Retire(ctx, h.incarnationID(t, resp.NodeName)); err != nil {
		t.Fatal(err)
	}
	if !h.gone(resp.NodeName)() {
		t.Fatal("retire left the node behind")
	}
	if h.tailnet.live(resp.TailnetKey) {
		t.Fatal("retire left the tailnet node live")
	}
	if !h.tailnet.live(other.TailnetKey) {
		t.Fatal("retire expired another install that reports the retired name")
	}

	// It comes back, as a kubelet that still has its credentials would, and
	// tries the tailnet again.
	h.client.ClearActions()
	h.addNode(t, resp.NodeName)
	if err := h.tailnet.register(resp.TailnetKey, "gpu-box"); err == nil {
		t.Fatal("the retired install registered on the tailnet again")
	}
	eventually(t, "the returning node to be deleted", h.gone(resp.NodeName))
	for _, a := range h.client.Actions() {
		if a.GetVerb() == "patch" {
			t.Fatalf("returning node was patched: %v", a)
		}
	}
	if h.tailnet.live(resp.TailnetKey) {
		t.Fatal("tailnet node live again")
	}
	inc, err := h.store.IncarnationByNode(ctx, resp.NodeName)
	if err != nil || inc.State != enrol.StateRetired {
		t.Fatalf("incarnation %+v %v, want retired", inc, err)
	}
}

// An install retired before its agent reached the tailnet cannot get on later
// with the key it was given.
func TestRetiredUnusedKeyStaysOut(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	resp := h.enrolled(t)
	if err := h.store.Retire(ctx, h.incarnationID(t, resp.NodeName)); err != nil {
		t.Fatal(err)
	}
	if err := h.tailnet.register(resp.TailnetKey, resp.NodeName); err == nil {
		t.Fatal("an unused key registered after retirement")
	}
	if h.tailnet.live(resp.TailnetKey) {
		t.Fatal("the retired install is on the tailnet")
	}
}

func TestNodesDelete(t *testing.T) {
	h := newHarness(t)
	n := &Nodes{Client: h.client}
	h.addNode(t, "scav-a-1")
	if err := n.DeleteNode(context.Background(), "scav-a-1"); err != nil {
		t.Fatal(err)
	}
	if !h.gone("scav-a-1")() {
		t.Fatal("node still there")
	}
	// Already gone counts as deleted.
	if err := n.DeleteNode(context.Background(), "scav-a-1"); err != nil {
		t.Fatalf("deleting a missing node: %v", err)
	}
	// Any other failure is an error.
	h.client.PrependReactor("delete", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver down")
	})
	if err := n.DeleteNode(context.Background(), "scav-a-1"); err == nil {
		t.Fatal("delete failure swallowed")
	}
}

// A registration Headscale committed before the revoke but listed only after
// the first expire attempt is expired by a later attempt. The step is not done,
// nor the range released, before the settle delay has passed.
func TestRetireLateTailnetNode(t *testing.T) {
	prev := enrol.TailnetSettle
	enrol.TailnetSettle = 2 * time.Second
	t.Cleanup(func() { enrol.TailnetSettle = prev })

	h := newHarness(t)
	ctx := context.Background()
	resp := h.enrolled(t)
	if err := h.tailnet.registerLate(resp.TailnetKey, "gpu-box"); err != nil {
		t.Fatal(err)
	}
	id := h.incarnationID(t, resp.NodeName)
	released := func() bool {
		var n int
		if err := h.db.DB().Get(&n, "SELECT COUNT(*) FROM incarnations WHERE id = ? AND released_at IS NOT NULL", id); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}

	// The first attempt revokes the key and sees no node.
	if err := h.store.Retire(ctx, id); !errors.Is(err, enrol.ErrCleanupPending) {
		t.Fatalf("retire: %v, want ErrCleanupPending while the tailnet settles", err)
	}
	if released() {
		t.Fatal("released before the settle delay")
	}

	// The node lands, live. The next attempt, still early, expires it but stays
	// pending.
	h.tailnet.land()
	if !h.tailnet.live(resp.TailnetKey) {
		t.Fatal("the late node is not live")
	}
	r := &enrol.Retirer{Store: h.store}
	if err := r.Sweep(ctx); !errors.Is(err, enrol.ErrCleanupPending) {
		t.Fatalf("early sweep: %v, want ErrCleanupPending", err)
	}
	if h.tailnet.live(resp.TailnetKey) {
		t.Fatal("the late node was not expired")
	}
	if released() {
		t.Fatal("released before the settle delay")
	}

	time.Sleep(enrol.TailnetSettle)
	if err := r.Sweep(ctx); err != nil {
		t.Fatalf("sweep after the settle delay: %v", err)
	}
	if !released() {
		t.Fatal("not released after the settle delay")
	}
	if h.tailnet.live(resp.TailnetKey) {
		t.Fatal("the late node is live")
	}
}

// addPendingNode registers name as join's k3s config makes the kubelet do: with
// the pending taint, next to one of its own.
func (h *harness) addPendingNode(t *testing.T, name string) {
	t.Helper()
	_, err := h.client.CoreV1().Nodes().Create(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.NodeSpec{Taints: []corev1.Taint{
			{Key: TaintPending, Value: "true", Effect: corev1.TaintEffectNoSchedule},
			{Key: "node.kubernetes.io/not-ready", Effect: corev1.TaintEffectNoSchedule},
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
}

func hasTaint(n *corev1.Node, key string) bool {
	for _, tt := range n.Spec.Taints {
		if tt.Key == key {
			return true
		}
	}
	return false
}

// A pending node keeps the pending taint, so no pod lands on it. Approval
// removes the taint, and only that one.
func TestApproveRemovesPendingTaint(t *testing.T) {
	h := newHarness(t)
	resp := h.enrolled(t)
	h.addPendingNode(t, resp.NodeName)
	b, rec := h.run(t, time.Hour)

	eventually(t, "the pending node to be reconciled", func() bool { return rec.count(resp.NodeName) >= 1 })
	if n := h.node(t, resp.NodeName); !hasTaint(n, TaintPending) {
		t.Fatalf("pending node lost its taint: %v", n.Spec.Taints)
	}

	if _, err := h.store.Approve(context.Background(), resp.MachineID); err != nil {
		t.Fatal(err)
	}
	b.Kick()
	eventually(t, "the pending taint to go", func() bool { return !hasTaint(h.node(t, resp.NodeName), TaintPending) })
	n := h.node(t, resp.NodeName)
	if !hasTaint(n, "node.kubernetes.io/not-ready") {
		t.Fatalf("removing the pending taint took another one: %v", n.Spec.Taints)
	}
	wantPlacement(t, n, resp.MachineID, resp.PodCIDR)

	// Should the taint come back, the next pass takes it off again.
	n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: TaintPending, Value: "true", Effect: corev1.TaintEffectNoSchedule})
	if _, err := h.client.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	b.Kick()
	eventually(t, "the pending taint to go again", func() bool { return !hasTaint(h.node(t, resp.NodeName), TaintPending) })
}

func TestPinKueue(t *testing.T) {
	objs, err := ParseManifest(deploy.Kueue)
	if err != nil {
		t.Fatal(err)
	}
	pinned := 0
	for _, o := range objs {
		PinKueue(o)
		sel, found, _ := unstructured.NestedStringMap(o.Object, "spec", "template", "spec", "nodeSelector")
		if found && sel[ControlPlaneLabel] == "true" {
			pinned++
			if o.GetName() != "kueue-controller-manager" {
				t.Errorf("pinned %s", o.GetName())
			}
		}
	}
	if pinned != 1 {
		t.Fatalf("pinned %d objects, want 1", pinned)
	}
}
