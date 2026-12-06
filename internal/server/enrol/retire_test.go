package enrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/tailnet"
	"github.com/rs/zerolog"
)

// The tailnet settle delay is off in this package's tests, but where a test
// sets it.
func TestMain(m *testing.M) {
	TailnetSettle = 0
	os.Exit(m.Run())
}

// fakeCleanup records the names it is called with and fails with err while set.
// While block is set, each call waits for it to close first.
type fakeCleanup struct {
	mu    sync.Mutex
	calls []string
	err   error
	block chan struct{}
}

func (f *fakeCleanup) call(name string) error {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *fakeCleanup) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeCleanup) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

type nodeDeleter struct{ *fakeCleanup }

func (d nodeDeleter) DeleteNode(_ context.Context, name string) error { return d.call(name) }

// tailnetExpirer records node expiries in its fakeCleanup, ExpireNodesByKey as
// key:<id>, and key revocations in revokes.
type tailnetExpirer struct {
	*fakeCleanup
	revokes *fakeCleanup
}

func (e tailnetExpirer) RevokeKey(_ context.Context, keyID uint64) error {
	return e.revokes.call(fmt.Sprintf("key:%d", keyID))
}

func (e tailnetExpirer) ExpireNode(_ context.Context, hostname string) error { return e.call(hostname) }

func (e tailnetExpirer) ExpireNodesByKey(_ context.Context, keyID uint64) error {
	return e.call(fmt.Sprintf("key:%d", keyID))
}

type tokenDeleter struct{ *fakeCleanup }

func (d tokenDeleter) DeleteBootstrapToken(_ context.Context, id string) error { return d.call(id) }

// retireState is what the database says about an incarnation's retirement.
type retireState struct {
	State       string     `db:"state"`
	TokenID     string     `db:"bootstrap_token_id"`
	CreatedAt   time.Time  `db:"created_at"`
	Tombstoned  *time.Time `db:"tombstoned_at"`
	Released    *time.Time `db:"released_at"`
	IncarnID    string     `db:"id"`
	MachineID   string     `db:"machine_id"`
	KeyID       int64      `db:"tailnet_key_id"`
	StepsByName map[string]bool
}

func (h *harness) retireState(t *testing.T, node string) retireState {
	t.Helper()
	var st retireState
	if err := h.db.DB().Get(&st, `SELECT id, machine_id, state, bootstrap_token_id, tailnet_key_id, created_at, tombstoned_at, released_at
		FROM incarnations WHERE node_name = ?`, node); err != nil {
		t.Fatal(err)
	}
	var steps []string
	if err := h.db.DB().Select(&steps, "SELECT step FROM retire_steps WHERE incarnation_id = ?", st.IncarnID); err != nil {
		t.Fatal(err)
	}
	st.StepsByName = map[string]bool{}
	for _, s := range steps {
		st.StepsByName[s] = true
	}
	return st
}

// keyCall is how the fake tailnet records an ExpireByKey of node's key.
func (h *harness) keyCall(t *testing.T, node string) string {
	t.Helper()
	id := h.retireState(t, node).KeyID
	if id == 0 {
		t.Fatalf("%s has no tailnet key id", node)
	}
	return fmt.Sprintf("key:%d", id)
}

func wantCalls(t *testing.T, what string, f *fakeCleanup, want ...string) {
	t.Helper()
	if got := f.got(); !slices.Equal(got, want) {
		t.Fatalf("%s calls %v, want %v", what, got, want)
	}
}

// TestRetireSteps: each step runs once, and a crash after step 1 resumes at step
// 2 on the next call. The range is released only once every step is done.
func TestRetireSteps(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := h.retireState(t, resp.NodeName)
	tokID := before.TokenID
	if tokID == "" {
		t.Fatal("no bootstrap token id after enrolment")
	}

	if err := h.store.Retire(ctx, "no-such-incarnation"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retiring an unknown incarnation: %v, want ErrNotFound", err)
	}

	// Step 1 works, then everything after it fails, as if the server died there.
	h.tailnet.setErr(errors.New("tailnet down"))
	h.tokens.setErr(errors.New("k3s down"))
	h.now = h.now.Add(time.Minute)
	err = h.store.Retire(ctx, before.IncarnID)
	if !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire with failing steps: %v, want ErrCleanupPending", err)
	}
	st := h.retireState(t, resp.NodeName)
	if st.State != StateRetired || st.Tombstoned == nil || !st.Tombstoned.Equal(h.now) {
		t.Fatalf("after the first try %+v, want retired at %v", st, h.now)
	}
	if st.Released != nil || !st.StepsByName[StepDeleteNode] || st.StepsByName[StepExpireTailnet] ||
		st.StepsByName[StepDeleteToken] || st.StepsByName[StepReleaseRange] {
		t.Fatalf("after the first try %+v, want only delete_node done", st)
	}
	if st.TokenID != tokID {
		t.Fatalf("token id %q forgotten before it was deleted", st.TokenID)
	}

	// The next call resumes at step 2 and does not run step 1 again.
	h.tailnet.setErr(nil)
	h.tokens.setErr(nil)
	tombstoned := *st.Tombstoned
	h.now = h.now.Add(time.Minute)
	if err := h.store.Retire(ctx, before.IncarnID); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, "node delete", h.nodes, resp.NodeName)
	wantCalls(t, "tailnet expire", h.tailnet, h.keyCall(t, resp.NodeName), h.keyCall(t, resp.NodeName))
	wantCalls(t, "token delete", h.tokens, tokID, tokID)
	st = h.retireState(t, resp.NodeName)
	if !st.Tombstoned.Equal(tombstoned) {
		t.Fatalf("tombstone moved from %v to %v", tombstoned, st.Tombstoned)
	}
	for _, step := range []string{StepDeleteNode, StepExpireTailnet, StepDeleteToken, StepReleaseRange} {
		if !st.StepsByName[step] {
			t.Fatalf("step %s not recorded", step)
		}
	}
	if st.Released == nil || !st.Released.Equal(h.now) || st.TokenID != "" {
		t.Fatalf("after the second try %+v, want released and token forgotten", st)
	}

	// Done means done: nothing runs again.
	if err := h.store.Retire(ctx, before.IncarnID); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, "node delete", h.nodes, resp.NodeName)
	wantCalls(t, "tailnet expire", h.tailnet, h.keyCall(t, resp.NodeName), h.keyCall(t, resp.NodeName))
	wantCalls(t, "token delete", h.tokens, tokID, tokID)
}

// The tailnet step goes by the key the incarnation enrolled with.
func TestRetireExpiresByKey(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	if _, err := h.enrolNew(t, m.ID); err != nil { // key 1, on another incarnation
		t.Fatal(err)
	}
	other, _ := h.machine(t)
	resp, err := h.enrolNew(t, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := h.retireState(t, resp.NodeName)
	if st.KeyID != 2 {
		t.Fatalf("tailnet key id %d, want 2", st.KeyID)
	}
	if err := h.store.Retire(ctx, st.IncarnID); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, "tailnet expire", h.tailnet, "key:2")
}

// With no key id recorded, the step falls back to the hostname, and there a node
// that is already gone counts as expired. An incarnation without a bootstrap
// token left skips the delete.
func TestRetireHostnameFallback(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := h.retireState(t, resp.NodeName)
	if err := h.store.ClearBootstrapToken(ctx, st.IncarnID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.DB().Exec("UPDATE incarnations SET tailnet_key_id = 0 WHERE id = ?", st.IncarnID); err != nil {
		t.Fatal(err)
	}
	h.tailnet.setErr(fmt.Errorf("%w: %s", tailnet.ErrNodeNotFound, resp.NodeName))
	if err := h.store.Retire(ctx, st.IncarnID); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, "tailnet expire", h.tailnet, resp.NodeName)
	wantCalls(t, "token delete", h.tokens)
	if st := h.retireState(t, resp.NodeName); st.Released == nil {
		t.Fatalf("%+v, want released", st)
	}
}

// ErrNodeNotFound means nothing for a key: the step fails and is retried.
func TestRetireKeyErrorRetried(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.tailnet.setErr(fmt.Errorf("%w: %s", tailnet.ErrNodeNotFound, resp.NodeName))
	if err := h.store.Retire(context.Background(), h.retireState(t, resp.NodeName).IncarnID); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire: %v, want ErrCleanupPending", err)
	}
}

// Every step but the last runs even when an earlier one fails, and the range stays
// held until all of them are done.
func TestRetireStepFailureHoldsRange(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := h.retireState(t, resp.NodeName)
	h.nodes.setErr(errors.New("k3s down"))
	if err := h.store.Retire(ctx, st.IncarnID); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire: %v, want ErrCleanupPending", err)
	}
	wantCalls(t, "tailnet expire", h.tailnet, h.keyCall(t, resp.NodeName))
	wantCalls(t, "token delete", h.tokens, st.TokenID)
	if got := h.retireState(t, resp.NodeName); got.Released != nil || got.StepsByName[StepReleaseRange] {
		t.Fatalf("%+v released with the node delete pending", got)
	}
}

// Without the cleanup dependencies the tombstone still lands, and the steps wait.
func TestRetireNotWired(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	bare := New(h.db.DB(), Config{})
	st := h.retireState(t, resp.NodeName)
	if err := bare.Retire(ctx, st.IncarnID); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire: %v, want ErrCleanupPending", err)
	}
	if got := h.retireState(t, resp.NodeName); got.State != StateRetired || got.Released != nil || len(got.StepsByName) != 0 {
		t.Fatalf("%+v, want retired with no step done", got)
	}
}

// Enrolling again tombstones the machine's pending or active incarnation in the
// same transaction. Its cleanup is left to the Retirer.
func TestReEnrolRetiresPrevious(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	first, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Approve(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	firstTok := h.retireState(t, first.NodeName).TokenID

	h.now = h.now.Add(time.Minute)
	second, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	old := h.retireState(t, first.NodeName)
	cur := h.retireState(t, second.NodeName)
	if old.State != StateRetired || old.Tombstoned == nil || !old.Tombstoned.Equal(cur.CreatedAt) {
		t.Fatalf("first incarnation %+v, want retired at the second's creation %v", old, cur.CreatedAt)
	}
	if old.Released != nil || len(old.StepsByName) != 0 {
		t.Fatalf("first incarnation %+v cleaned before enrol returned", old)
	}
	if cur.State != StatePending || cur.Tombstoned != nil || cur.TokenID == "" {
		t.Fatalf("second incarnation %+v, want pending and untouched", cur)
	}

	if err := (&Retirer{Store: h.store}).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if st := h.retireState(t, first.NodeName); st.Released == nil || st.TokenID != "" {
		t.Fatalf("first incarnation %+v, want cleaned and released", st)
	}
	wantCalls(t, "node delete", h.nodes, first.NodeName)
	wantCalls(t, "tailnet expire", h.tailnet, h.keyCall(t, first.NodeName))
	wantCalls(t, "token delete", h.tokens, firstTok)
	if st := h.retireState(t, second.NodeName); st.State != StatePending {
		t.Fatalf("second incarnation %+v, want pending", st)
	}
}

// Enrol returns while the cleanup of the install it replaced is stuck: the
// Retirer, woken by the enrolment, does that work.
func TestReEnrolDoesNotWaitForCleanup(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	first, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	h.nodes.mu.Lock()
	h.nodes.block = block
	h.nodes.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Retirer{Store: h.store, Interval: time.Hour}).Run(ctx)
	}()
	unblock := sync.OnceFunc(func() { close(block) })
	defer func() {
		unblock()
		cancel()
		<-done
	}()

	enrolled := make(chan error, 1)
	go func() {
		_, err := h.enrolNew(t, m.ID)
		enrolled <- err
	}()
	select {
	case err := <-enrolled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("enrol waited for the cleanup of the install it replaced")
	}

	// The kick reached the Retirer, which is stuck in the node delete.
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(h.nodes.got(), first.NodeName) {
		if time.Now().After(deadline) {
			t.Fatal("the Retirer was not woken by the enrolment")
		}
		time.Sleep(5 * time.Millisecond)
	}
	unblock()
	for h.retireState(t, first.NodeName).Released == nil {
		if time.Now().After(deadline) {
			t.Fatal("the replaced install was not released")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRetirerDefaultsAndLogs(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// A zero or negative interval means the default, not a ticker panic.
	for _, iv := range []time.Duration{0, -time.Second} {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		(&Retirer{Store: h.store, Interval: iv}).Run(ctx)
	}

	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.nodes.setErr(errors.New("k3s down"))
	if err := h.store.Retire(ctx, h.retireState(t, resp.NodeName).IncarnID); !errors.Is(err, ErrCleanupPending) {
		t.Fatal(err)
	}

	// Headscale's test init sets the global level to error; this test reads warnings.
	prev := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.TraceLevel)
	t.Cleanup(func() { zerolog.SetGlobalLevel(prev) })
	var buf bytes.Buffer
	logger := zerolog.New(&buf)
	r := &Retirer{Store: h.store, Logger: &logger}
	lines := func() int { return strings.Count(buf.String(), "\n") }
	r.sweepAndLog(ctx)
	r.sweepAndLog(ctx)
	if n := lines(); n != 1 {
		t.Fatalf("%d log lines for one stuck error, want 1:\n%s", n, buf.String())
	}
	h.nodes.setErr(errors.New("apiserver refused"))
	r.sweepAndLog(ctx)
	if n := lines(); n != 2 {
		t.Fatalf("%d log lines after the error changed, want 2:\n%s", n, buf.String())
	}
	h.nodes.setErr(nil)
	r.sweepAndLog(ctx)
	h.nodes.setErr(errors.New("k3s down"))
	m2, _ := h.machine(t)
	resp2, err := h.enrolNew(t, m2.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.store.Retire(ctx, h.retireState(t, resp2.NodeName).IncarnID)
	r.sweepAndLog(ctx)
	if n := lines(); n != 3 {
		t.Fatalf("%d log lines, want 3 once another incarnation gets stuck:\n%s", n, buf.String())
	}
}

func TestSweep(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	r := &Retirer{Store: h.store}
	if err := r.Sweep(ctx); err != nil {
		t.Fatalf("sweep with nothing to do: %v", err)
	}

	var nodes []string
	for range 2 {
		m, _ := h.machine(t)
		resp, err := h.enrolNew(t, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, resp.NodeName)
	}
	live, err := h.enrolNew(t, func() string { m, _ := h.machine(t); return m.ID }())
	if err != nil {
		t.Fatal(err)
	}

	h.tailnet.setErr(errors.New("tailnet down"))
	for _, n := range nodes {
		if err := h.store.Retire(ctx, h.retireState(t, n).IncarnID); !errors.Is(err, ErrCleanupPending) {
			t.Fatalf("retire %s: %v", n, err)
		}
	}
	if err := r.Sweep(ctx); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("sweep with the tailnet down: %v, want ErrCleanupPending", err)
	}
	h.tailnet.setErr(nil)
	if err := r.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if st := h.retireState(t, n); st.Released == nil {
			t.Fatalf("%s %+v, want released", n, st)
		}
	}
	if st := h.retireState(t, live.NodeName); st.State != StatePending || len(st.StepsByName) != 0 {
		t.Fatalf("live incarnation %+v touched by the sweep", st)
	}
	wantCalls(t, "node delete", h.nodes, nodes...)
}

func TestRetireMachine(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, spare := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Approve(ctx, m.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := h.store.RetireMachine(ctx, "nosuchid"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retiring an unknown machine: %v, want ErrNotFound", err)
	}
	h.now = h.now.Add(time.Minute)
	retired, err := h.store.RetireMachine(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(retired, []string{resp.NodeName}) {
		t.Fatalf("retired %v, want [%s]", retired, resp.NodeName)
	}
	var retiredAt *time.Time
	if err := h.db.DB().Get(&retiredAt, "SELECT retired_at FROM machines WHERE id = ?", m.ID); err != nil {
		t.Fatal(err)
	}
	if retiredAt == nil || !retiredAt.Equal(h.now) {
		t.Fatalf("machine retired_at %v, want %v", retiredAt, h.now)
	}
	if st := h.retireState(t, resp.NodeName); st.State != StateRetired || st.Released == nil {
		t.Fatalf("incarnation %+v, want retired and released", st)
	}
	wantCalls(t, "node delete", h.nodes, resp.NodeName)

	// Its join tokens no longer work, and it gets no new ones.
	if _, err := h.store.Enrol(ctx, enrolReq(t, spare)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("enrol with a retired machine's token: %v, want ErrTokenInvalid", err)
	}
	if _, err := h.store.IssueToken(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token for a retired machine: %v, want ErrNotFound", err)
	}

	// Retiring again changes nothing.
	again, err := h.store.RetireMachine(ctx, m.ID)
	if err != nil || len(again) != 0 {
		t.Fatalf("second retire %v %v", again, err)
	}
	wantCalls(t, "node delete", h.nodes, resp.NodeName)
}

func enrolReq(t *testing.T, token string) joinproto.EnrolRequest {
	t.Helper()
	return joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)}
}

// expire_tailnet is two-phase: the key is revoked once, then the step is done
// only on an attempt that starts TailnetSettle after the revoke and finds no live
// node. Earlier attempts expire what they see and leave it pending, and the range
// stays held.
func TestRetireTailnetSettles(t *testing.T) {
	prev := TailnetSettle
	TailnetSettle = 30 * time.Second
	t.Cleanup(func() { TailnetSettle = prev })

	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	id := h.retireState(t, resp.NodeName).IncarnID
	key := h.keyCall(t, resp.NodeName)

	// A failing revoke records nothing and expires nothing.
	h.revokes.setErr(errors.New("headscale busy"))
	if err := h.store.Retire(ctx, id); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire with the revoke failing: %v", err)
	}
	if st := h.retireState(t, resp.NodeName); st.StepsByName[StepRevokeKey] {
		t.Fatal("revoke recorded though it failed")
	}
	wantCalls(t, "tailnet expire", h.tailnet)
	h.revokes.setErr(nil)

	revokedAt := h.now
	if err := h.store.Retire(ctx, id); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("retire right after the revoke: %v, want ErrCleanupPending", err)
	}
	st := h.retireState(t, resp.NodeName)
	if !st.StepsByName[StepRevokeKey] || st.StepsByName[StepExpireTailnet] || st.Released != nil {
		t.Fatalf("right after the revoke %+v, want revoked, expire pending, range held", st)
	}
	if !st.StepsByName[StepDeleteNode] || !st.StepsByName[StepDeleteToken] {
		t.Fatalf("other steps waited for the tailnet: %+v", st)
	}

	h.now = revokedAt.Add(TailnetSettle - time.Second)
	if err := (&Retirer{Store: h.store}).Sweep(ctx); !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("sweep before the settle delay: %v", err)
	}
	if st := h.retireState(t, resp.NodeName); st.StepsByName[StepExpireTailnet] || st.Released != nil {
		t.Fatalf("before the settle delay %+v, want pending", st)
	}

	h.now = revokedAt.Add(TailnetSettle)
	if err := (&Retirer{Store: h.store}).Sweep(ctx); err != nil {
		t.Fatalf("sweep after the settle delay: %v", err)
	}
	if st := h.retireState(t, resp.NodeName); !st.StepsByName[StepExpireTailnet] || st.Released == nil {
		t.Fatalf("after the settle delay %+v, want done and released", st)
	}
	// One revoke; every attempt after it expired what it saw.
	wantCalls(t, "key revoke", h.revokes, key, key)
	wantCalls(t, "tailnet expire", h.tailnet, key, key, key)
}
