package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/database"
)

type fakeKeys struct {
	mu    sync.Mutex
	calls []keyCall
	err   error
}

type keyCall struct {
	reusable bool
	tags     []string
	ttl      time.Duration
}

// NodeKeyID mints key n with id n, counting from 1.
func (f *fakeKeys) NodeKeyID(_ context.Context, reusable bool, tags []string, ttl time.Duration) (string, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", 0, f.err
	}
	f.calls = append(f.calls, keyCall{reusable, tags, ttl})
	return fmt.Sprintf("hskey-auth-%d", len(f.calls)), uint64(len(f.calls)), nil
}

type fakeBoot struct {
	mu  sync.Mutex
	n   int
	ttl time.Duration
	err error
}

func (f *fakeBoot) Create(_ context.Context, ttl time.Duration, _ string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", "", f.err
	}
	f.n++
	f.ttl = ttl
	id := fmt.Sprintf("abc%03d", f.n)
	return id + ".secretsecret0000", id, nil
}

type harness struct {
	db      *database.Database
	store   *Store
	keys    *fakeKeys
	boot    *fakeBoot
	nodes   *fakeCleanup
	tailnet *fakeCleanup
	revokes *fakeCleanup
	tokens  *fakeCleanup
	now     time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h := &harness{
		db:      db,
		keys:    &fakeKeys{},
		boot:    &fakeBoot{},
		nodes:   &fakeCleanup{},
		tailnet: &fakeCleanup{},
		revokes: &fakeCleanup{},
		tokens:  &fakeCleanup{},
		now:     time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
	}
	h.store = New(db.DB(), Config{
		Keys:            h.keys,
		Bootstrap:       h.boot,
		Nodes:           nodeDeleter{h.nodes},
		Tailnet:         tailnetExpirer{h.tailnet, h.revokes},
		Tokens:          tokenDeleter{h.tokens},
		ServerTailnetIP: "100.64.0.1",
		ControlURL:      "https://hs.example.com",
		Classes:         []string{"rtx4090-24g", "a100-80g"},
		Teams:           []string{"team-a", "team-b"},
		PodMaxPIDs:      4096,
		Reserve:         joinproto.Reserve{CPU: "2", Memory: "4Gi"},
		Now:             func() time.Time { return h.now },
	})
	return h
}

func newKey(t *testing.T) []byte {
	t.Helper()
	k, err := joinproto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func (h *harness) machine(t *testing.T) (Machine, string) {
	t.Helper()
	m, token, err := h.store.CreateMachine(context.Background(), "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	return m, token
}

func (h *harness) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := h.db.DB().Get(&n, "SELECT COUNT(*) FROM "+table); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEnrol(t *testing.T) {
	h := newHarness(t)
	m, token := h.machine(t)
	if !strings.HasPrefix(token, "scav_") {
		t.Fatalf("token %q lacks the scav_ prefix", token)
	}
	if len(m.ID) != 8 || strings.ToLower(m.ID) != m.ID {
		t.Fatalf("machine id %q is not 8 lowercase characters", m.ID)
	}

	resp, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{
		Token: token, PublicKey: newKey(t), Hostname: "gpu-box",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := joinproto.EnrolResponse{
		MachineID:       m.ID,
		NodeName:        "scav-" + m.ID + "-1",
		PodCIDR:         "10.40.0.0/24",
		TailnetKey:      "hskey-auth-1",
		ServerTailnetIP: "100.64.0.1",
		K3sToken:        "abc001.secretsecret0000",
		APIAddress:      "198.18.0.1:6443",
		ControlURL:      "https://hs.example.com",
		PodMaxPIDs:      4096,
		Reserve:         joinproto.Reserve{CPU: "2", Memory: "4Gi"},
	}
	if *resp != want {
		t.Fatalf("Enrol = %+v, want %+v", *resp, want)
	}

	if len(h.keys.calls) != 1 {
		t.Fatalf("NodeKey called %d times", len(h.keys.calls))
	}
	c := h.keys.calls[0]
	if c.reusable || len(c.tags) != 1 || c.tags[0] != "tag:scav-node" || c.ttl != 15*time.Minute {
		t.Fatalf("NodeKey called with %+v", c)
	}
	if h.boot.ttl != 10*time.Minute {
		t.Fatalf("bootstrap token ttl %v", h.boot.ttl)
	}

	var inc struct {
		State   string `db:"state"`
		BootID  string `db:"bootstrap_token_id"`
		Seq     int    `db:"seq"`
		PodCIDR string `db:"pod_cidr"`
	}
	if err := h.db.DB().Get(&inc, "SELECT state, bootstrap_token_id, seq, pod_cidr FROM incarnations"); err != nil {
		t.Fatal(err)
	}
	if inc.State != "pending" || inc.BootID != "abc001" || inc.Seq != 1 || inc.PodCIDR != "10.40.0.0/24" {
		t.Fatalf("incarnation %+v", inc)
	}

	// A second install of the same machine, with a new token, is the next incarnation.
	token2, err := h.store.IssueToken(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token2, PublicKey: newKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.NodeName != "scav-"+m.ID+"-2" || resp2.PodCIDR != "10.40.1.0/24" {
		t.Fatalf("second incarnation %+v", resp2)
	}
}

// Review Focus 1: a replayed join token is refused and creates nothing.
func TestTokenSingleUse(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	req := joinproto.EnrolRequest{Token: token, PublicKey: newKey(t), Hostname: "gpu-box"}

	if _, err := h.store.Enrol(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	_, err := h.store.Enrol(context.Background(), req)
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("second enrol: %v, want ErrTokenInvalid", err)
	}
	if n := h.count(t, "incarnations"); n != 1 {
		t.Fatalf("%d incarnations after a replay, want 1", n)
	}
	if len(h.keys.calls) != 1 || h.boot.n != 1 {
		t.Fatalf("replay minted keys: %d tailnet, %d bootstrap", len(h.keys.calls), h.boot.n)
	}
}

func TestTokenSingleUseConcurrent(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)

	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
			if err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, ErrTokenInvalid) {
				t.Errorf("enrol: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d enrolments succeeded with one token, want 1", ok)
	}
	if n := h.count(t, "incarnations"); n != 1 {
		t.Fatalf("%d incarnations, want 1", n)
	}
}

func TestTokenExpires(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	h.now = h.now.Add(16 * time.Minute)

	_, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("enrol with a 16 minute old token: %v, want ErrTokenInvalid", err)
	}
	if n := h.count(t, "incarnations"); n != 0 {
		t.Fatalf("%d incarnations, want 0", n)
	}

	// Just inside the 15 minutes it still works.
	_, token = h.machine(t)
	h.now = h.now.Add(14*time.Minute + 59*time.Second)
	if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)}); err != nil {
		t.Fatalf("enrol with a fresh token: %v", err)
	}
}

func TestUnknownToken(t *testing.T) {
	h := newHarness(t)
	h.machine(t)
	for _, tok := range []string{"", "scav_nope", "garbage"} {
		_, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: tok, PublicKey: newKey(t)})
		if !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("enrol with %q: %v, want ErrTokenInvalid", tok, err)
		}
	}
}

func TestTokenStoredHashed(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	raw := strings.TrimPrefix(token, "scav_")

	rows, err := h.db.DB().Query("SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()

	for _, table := range tables {
		rows, err := h.db.DB().Queryx("SELECT * FROM " + table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			vals, err := rows.SliceScan()
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				var s string
				switch v := v.(type) {
				case string:
					s = v
				case []byte:
					s = string(v)
				default:
					continue
				}
				if strings.Contains(strings.ToLower(s), strings.ToLower(raw)) {
					t.Fatalf("table %s holds the raw token", table)
				}
			}
		}
		rows.Close()
	}

	if n := h.count(t, "join_tokens"); n != 1 {
		t.Fatalf("%d join tokens, want 1", n)
	}
}

func TestEnrolRejectsBadKey(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 1951), make([]byte, 1953)} {
		_, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: key})
		if !errors.Is(err, ErrBadRequest) {
			t.Fatalf("key of %d bytes: %v, want ErrBadRequest", len(key), err)
		}
	}
	// The token survives a bad request.
	if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)}); err != nil {
		t.Fatal(err)
	}
}

// A 32 byte Ed25519 key from an older install is refused, with what to do.
func TestEnrolRefusesEd25519Key(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	// An Ed25519 public key is 32 bytes.
	pub := make([]byte, 32)
	rand.Read(pub)
	_, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: pub})
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("Ed25519 key: %v, want ErrBadRequest", err)
	}
	if !strings.Contains(err.Error(), "install key is not ML-DSA-65, run scav leave and join again") {
		t.Fatalf("error %q does not say what to do", err)
	}
	if n := h.count(t, "incarnations"); n != 0 {
		t.Fatalf("%d incarnations, want 0", n)
	}
}

// When minting fails nothing is consumed and the owner can try again.
func TestEnrolFailureKeepsToken(t *testing.T) {
	for _, which := range []string{"tailnet", "bootstrap"} {
		t.Run(which, func(t *testing.T) {
			h := newHarness(t)
			_, token := h.machine(t)
			boom := errors.New("boom")
			if which == "tailnet" {
				h.keys.err = boom
			} else {
				h.boot.err = boom
			}

			req := joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)}
			if _, err := h.store.Enrol(context.Background(), req); !errors.Is(err, boom) {
				t.Fatalf("enrol: %v, want boom", err)
			}
			if n := h.count(t, "incarnations"); n != 0 {
				t.Fatalf("%d incarnations after a failed enrol", n)
			}

			h.keys.err, h.boot.err = nil, nil
			if _, err := h.store.Enrol(context.Background(), req); err != nil {
				t.Fatalf("retry after failure: %v", err)
			}
		})
	}
}

func TestEnrolNotReady(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	s := New(h.db.DB(), Config{})
	if _, err := s.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)}); !errors.Is(err, ErrNotReady) {
		t.Fatalf("enrol without a tailnet: %v, want ErrNotReady", err)
	}
}

// fillPodRanges gives n incarnations the n lowest ranges directly, without the
// cost of n enrolments: allocation scans every row, so filling the whole /13
// through Enrol takes over half a minute under -race.
func (h *harness) fillPodRanges(t *testing.T, machineID string, n int) []string {
	t.Helper()
	ctx := context.Background()
	tx, err := h.db.DB().BeginTxx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range n {
		if _, err := tx.Exec(`INSERT INTO incarnations
			(id, machine_id, seq, node_name, public_key, pod_cidr, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`,
			fmt.Sprintf("fill-%d", i), machineID, 1000+i, fmt.Sprintf("fill-%d", i),
			[]byte(fmt.Sprintf("key-%d", i)), podRanges[i], h.now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return append([]string(nil), podRanges[:n]...)
}

func (h *harness) enrolNew(t *testing.T, machineID string) (*joinproto.EnrolResponse, error) {
	t.Helper()
	token, err := h.store.IssueToken(context.Background(), machineID)
	if err != nil {
		t.Fatal(err)
	}
	return h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
}

// 10.40.0.0/13 holds 2048 /24s. Each incarnation gets its own. A range comes back
// only once its incarnation is released; retired is not enough.
func TestPodRangesUnique(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	cluster := netip.MustParsePrefix("10.40.0.0/13")

	if len(podRanges) != 2048 || podRanges[0] != "10.40.0.0/24" || podRanges[2047] != "10.47.255.0/24" {
		t.Fatalf("%d ranges, %s to %s", len(podRanges), podRanges[0], podRanges[len(podRanges)-1])
	}

	// Each enrolment retires the one before it. With the Node delete failing, none
	// of them is released, so each keeps its range.
	h.nodes.setErr(errors.New("k3s down"))

	// The last few go through Enrol, so the allocator works around held ranges.
	// The fill rows belong to another machine, so no enrolment retires them.
	filler, _ := h.machine(t)
	ranges := h.fillPodRanges(t, filler.ID, 2040)
	for range 8 {
		resp, err := h.enrolNew(t, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		ranges = append(ranges, resp.PodCIDR)
	}

	seen := map[string]bool{}
	for _, r := range ranges {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			t.Fatal(err)
		}
		if p.Bits() != 24 || !cluster.Contains(p.Addr()) || p.Masked() != p {
			t.Fatalf("pod range %s is not a /24 in %s", p, cluster)
		}
		if seen[r] {
			t.Fatalf("pod range %s handed out twice", r)
		}
		seen[r] = true
	}
	if len(seen) != 2048 {
		t.Fatalf("%d distinct ranges, want 2048", len(seen))
	}

	// Retired but not released: still held.
	if _, err := h.db.DB().Exec("UPDATE incarnations SET state = 'retired', tombstoned_at = ? WHERE pod_cidr IN (?, ?)",
		h.now, ranges[5], ranges[9]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.enrolNew(t, m.ID); !errors.Is(err, ErrNoPodRange) {
		t.Fatalf("enrol 2049: %v, want ErrNoPodRange", err)
	}
	var used int
	if err := h.db.DB().Get(&used, "SELECT COUNT(*) FROM join_tokens WHERE used_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if used != 8 {
		t.Fatalf("%d used tokens, want 8: running out must not use up the token", used)
	}

	// Release two, the later one first: the oldest release comes back first.
	release := func(cidr string, at time.Time) {
		if _, err := h.db.DB().Exec("UPDATE incarnations SET released_at = ? WHERE pod_cidr = ?", at, cidr); err != nil {
			t.Fatal(err)
		}
	}
	release(ranges[9], h.now.Add(time.Minute))
	release(ranges[5], h.now.Add(2*time.Minute))
	got, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PodCIDR != ranges[9] {
		t.Fatalf("reused %s, want the oldest released %s", got.PodCIDR, ranges[9])
	}
	got, err = h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PodCIDR != ranges[5] {
		t.Fatalf("reused %s, want %s", got.PodCIDR, ranges[5])
	}
	if _, err := h.enrolNew(t, m.ID); !errors.Is(err, ErrNoPodRange) {
		t.Fatalf("enrol after reusing both: %v, want ErrNoPodRange", err)
	}
}

// A never used range wins over a released one.
func TestPodRangeNeverUsedFirst(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	first, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.PodCIDR != "10.40.0.0/24" {
		t.Fatalf("first range %s", first.PodCIDR)
	}
	if _, err := h.db.DB().Exec("UPDATE incarnations SET state = 'retired', released_at = ?", h.now); err != nil {
		t.Fatal(err)
	}
	second, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if second.PodCIDR != "10.40.1.0/24" {
		t.Fatalf("second range %s, want the never used 10.40.1.0/24", second.PodCIDR)
	}
}

func TestEnrolRejectsDuplicateKey(t *testing.T) {
	h := newHarness(t)
	m, token := h.machine(t)
	key := newKey(t)
	if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: key}); err != nil {
		t.Fatal(err)
	}
	token2, err := h.store.IssueToken(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token2, PublicKey: key})
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("duplicate key: %v, want ErrBadRequest", err)
	}
	if len(h.keys.calls) != 1 {
		t.Fatalf("duplicate key minted a tailnet key")
	}
	// The token survives.
	if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token2, PublicKey: newKey(t)}); err != nil {
		t.Fatal(err)
	}
}

func TestEnrolHostname(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	for _, bad := range []string{"gpu box", "gpu_box", "gpu\nbox", "<script>", strings.Repeat("a", 254)} {
		token, err := h.store.IssueToken(context.Background(), m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t), Hostname: bad}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("hostname %q: %v, want ErrBadRequest", bad, err)
		}
	}
	for _, good := range []string{"", "gpu-box", "GPU-01.lab.example.com", strings.Repeat("a", 253)} {
		token, err := h.store.IssueToken(context.Background(), m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t), Hostname: good}); err != nil {
			t.Fatalf("hostname %q: %v", good, err)
		}
	}
}

func TestMachines(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a, _, err := h.store.CreateMachine(ctx, "a@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.store.CreateMachine(ctx, "b@example.com", "a100-80g", ""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "RTX4090", "rtx 4090", "-x", strings.Repeat("a", 64)} {
		if _, _, err := h.store.CreateMachine(ctx, "a@example.com", bad, ""); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("class %q: %v, want ErrBadRequest", bad, err)
		}
	}

	mine, err := h.store.MachinesOf(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(mine) != 1 || mine[0].ID != a.ID || mine[0].Class != "rtx4090-24g" || mine[0].OwnerEmail != "a@example.com" {
		t.Fatalf("MachinesOf = %+v", mine)
	}
	all, err := h.store.Machines(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("Machines = %d, want 2", len(all))
	}
	if mine[0].State != "" || mine[0].NodeName != "" {
		t.Fatalf("machine with no install shows state %q node %q", mine[0].State, mine[0].NodeName)
	}
}

// The list shows the state and node name of each machine's newest install.
func TestMachinesShowNewestInstall(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	if _, err := h.enrolNew(t, m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Approve(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	second, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := h.store.MachinesOf(ctx, m.OwnerEmail)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].NodeName != second.NodeName || ms[0].State != StatePending {
		t.Fatalf("MachinesOf = %+v, want node %s pending", ms, second.NodeName)
	}
	if _, err := h.store.Approve(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	all, err := h.store.Machines(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].NodeName != second.NodeName || all[0].State != StateActive {
		t.Fatalf("Machines = %+v, want node %s active", all, second.NodeName)
	}
}

func TestApprove(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)

	if _, err := h.store.Approve(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving with nothing pending: %v, want ErrNotFound", err)
	}
	if _, err := h.store.Approve(ctx, "nosuchid"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving an unknown machine: %v, want ErrNotFound", err)
	}

	first, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}

	h.now = h.now.Add(time.Minute)
	inc, err := h.store.Approve(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if inc.NodeName != second.NodeName || inc.State != StateActive || inc.Class != m.Class ||
		inc.ApprovedAt == nil || !inc.ApprovedAt.Equal(h.now) {
		t.Fatalf("approved %+v, want the newest pending incarnation %s", inc, second.NodeName)
	}

	got, err := h.store.IncarnationByNode(ctx, second.NodeName)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateActive || got.PodCIDR != second.PodCIDR || got.MachineID != m.ID ||
		got.Class != m.Class || got.BootstrapTokenID == "" {
		t.Fatalf("incarnation by node %+v", got)
	}
	// Enrolling the second retired the first, so it can never be approved.
	if got, err := h.store.IncarnationByNode(ctx, first.NodeName); err != nil || got.State != StateRetired {
		t.Fatalf("older incarnation %+v %v, want retired", got, err)
	}
	if _, err := h.store.IncarnationByNode(ctx, "scav-nobody-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown node: %v", err)
	}
	if _, err := h.store.Approve(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second approval: %v", err)
	}

	if err := h.store.ClearBootstrapToken(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.IncarnationByNode(ctx, second.NodeName); got.BootstrapTokenID != "" {
		t.Fatalf("bootstrap token id %q after clearing", got.BootstrapTokenID)
	}
}

func TestApproveRetiredMachine(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	resp, err := h.enrolNew(t, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if inc, err := h.store.IncarnationByNode(context.Background(), resp.NodeName); err != nil || inc.MachineRetired {
		t.Fatalf("before retiring: %+v %v", inc, err)
	}
	if _, err := h.db.DB().Exec("UPDATE machines SET retired_at = ? WHERE id = ?", h.now, m.ID); err != nil {
		t.Fatal(err)
	}
	if inc, err := h.store.IncarnationByNode(context.Background(), resp.NodeName); err != nil || !inc.MachineRetired {
		t.Fatalf("after retiring: %+v %v", inc, err)
	}
	if _, err := h.store.Approve(context.Background(), m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving on a retired machine: %v", err)
	}
}

// TestControlURLInEnrol checks the enrol answer carries Headscale's public
// URL, so the agent's tsnet node knows where control is.
func TestControlURLInEnrol(t *testing.T) {
	h := newHarness(t)
	_, token := h.machine(t)
	resp, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ControlURL != "https://hs.example.com" {
		t.Fatalf("ControlURL %q, want https://hs.example.com", resp.ControlURL)
	}
}

// An owner's email matches whatever case it was typed in, at machine add and at
// sign in.
func TestOwnerEmailCase(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _, err := h.store.CreateMachine(ctx, " Alice@Example.COM ", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	if m.OwnerEmail != "alice@example.com" {
		t.Fatalf("stored owner %q, want alice@example.com", m.OwnerEmail)
	}
	for _, signedIn := range []string{"alice@example.com", "Alice@example.com"} {
		mine, err := h.store.MachinesOf(ctx, signedIn)
		if err != nil {
			t.Fatal(err)
		}
		if len(mine) != 1 || mine[0].ID != m.ID {
			t.Fatalf("MachinesOf(%q) = %+v", signedIn, mine)
		}
	}
	got, err := h.store.Machine(ctx, m.ID)
	if err != nil || got.ID != m.ID || got.OwnerEmail != "alice@example.com" {
		t.Fatalf("Machine = %+v, %v", got, err)
	}
	if _, err := h.store.Machine(ctx, "nosuchid"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Machine of an unknown id: %v, want ErrNotFound", err)
	}
	if _, _, err := h.store.CreateMachine(ctx, "  ", "rtx4090-24g", ""); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("blank owner: %v, want ErrBadRequest", err)
	}
}

func TestCreateMachineTeamAndClass(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _, err := h.store.CreateMachine(ctx, "a@example.com", "rtx4090-24g", "team-a")
	if err != nil || m.Team != "team-a" {
		t.Fatalf("CreateMachine = %+v, %v", m, err)
	}
	got, err := h.store.Machine(ctx, m.ID)
	if err != nil || got.Team != "team-a" {
		t.Fatalf("Machine = %+v, %v", got, err)
	}
	m, _, err = h.store.CreateMachine(ctx, "a@example.com", "rtx4090-24g", "")
	if err != nil || m.Team != "" {
		t.Fatalf("no team: %+v, %v", m, err)
	}
	if _, _, err := h.store.CreateMachine(ctx, "a@example.com", "rtx4090-24g", "team-z"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown team: %v, want ErrBadRequest", err)
	}
	if _, _, err := h.store.CreateMachine(ctx, "a@example.com", "h100-80g", "team-a"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown class: %v, want ErrBadRequest", err)
	}
}

func TestSetTeam(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	if err := h.store.SetTeam(ctx, m.ID, "team-b"); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, m.ID); got.Team != "team-b" {
		t.Fatalf("team %q, want team-b", got.Team)
	}
	if err := h.store.SetTeam(ctx, m.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, m.ID); got.Team != "" {
		t.Fatalf("team %q, want empty", got.Team)
	}
	if err := h.store.SetTeam(ctx, m.ID, "team-z"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown team: %v", err)
	}
	if err := h.store.SetTeam(ctx, "nosuchid", "team-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown machine: %v", err)
	}
}

// The agent API checks a report against the key IncarnationByNode returns.
func TestIncarnationByNodePublicKey(t *testing.T) {
	h := newHarness(t)
	m, _ := h.machine(t)
	token, err := h.store.IssueToken(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	pub := newKey(t)
	resp, err := h.store.Enrol(context.Background(), joinproto.EnrolRequest{Token: token, PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.store.IncarnationByNode(context.Background(), resp.NodeName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, got.PublicKey) {
		t.Fatalf("public key %x, want %x", got.PublicKey, pub)
	}
}

// An incarnation's JSON never carries its public key.
func TestIncarnationJSONHasNoPublicKey(t *testing.T) {
	b, err := json.Marshal(Incarnation{ID: "i", PublicKey: []byte("secret-key-bytes")})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, bad := range []string{"public_key", "PublicKey", base64.StdEncoding.EncodeToString([]byte("secret-key-bytes"))} {
		if strings.Contains(s, bad) {
			t.Fatalf("incarnation JSON %s contains %q", s, bad)
		}
	}
}

// An admin hold is kept on the machine, with or without a note, until it is
// released.
func TestSetAdminHold(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	if got, _ := h.store.Machine(ctx, m.ID); got.AdminHold || got.AdminNote != "" {
		t.Fatalf("new machine held: %+v", got)
	}
	if err := h.store.SetAdminHold(ctx, m.ID, "disk swap", true); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, m.ID); !got.AdminHold || got.AdminNote != "disk swap" {
		t.Fatalf("after hold: %+v", got)
	}
	ms, err := h.store.Machines(ctx)
	if err != nil || len(ms) != 1 || !ms[0].AdminHold {
		t.Fatalf("Machines = %+v, %v", ms, err)
	}
	if err := h.store.SetAdminHold(ctx, m.ID, "ignored", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, m.ID); got.AdminHold || got.AdminNote != "" {
		t.Fatalf("after release: %+v", got)
	}
	if err := h.store.SetAdminHold(ctx, m.ID, "", true); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, m.ID); !got.AdminHold {
		t.Fatalf("hold without a note: %+v", got)
	}
	if err := h.store.SetAdminHold(ctx, "nosuchid", "x", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown machine: %v", err)
	}
}

func TestGlobalHold(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if on, err := h.store.GlobalHold(ctx); err != nil || on {
		t.Fatalf("GlobalHold = %v, %v, want off", on, err)
	}
	if err := h.store.SetGlobalHold(ctx, true); err != nil {
		t.Fatal(err)
	}
	if on, err := h.store.GlobalHold(ctx); err != nil || !on {
		t.Fatalf("GlobalHold = %v, %v, want on", on, err)
	}
	if err := h.store.SetGlobalHold(ctx, false); err != nil {
		t.Fatal(err)
	}
	if on, err := h.store.GlobalHold(ctx); err != nil || on {
		t.Fatalf("GlobalHold = %v, %v, want off", on, err)
	}
}

// A global hold that cannot be read is an error, never off.
func TestGlobalHoldReadError(t *testing.T) {
	h := newHarness(t)
	if err := h.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.GlobalHold(context.Background()); err == nil {
		t.Fatal("GlobalHold on a closed database gave no error")
	}
}

func TestSetDesiredVersion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a, _ := h.machine(t)
	b, _ := h.machine(t)
	gone, _ := h.machine(t)
	if _, err := h.store.RetireMachine(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, a.ID); got.DesiredVersion != "" {
		t.Fatalf("new machine wants %q", got.DesiredVersion)
	}
	if err := h.store.SetDesiredVersion(ctx, a.ID, "v0.2.0"); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.Machine(ctx, a.ID); got.DesiredVersion != "v0.2.0" {
		t.Fatalf("after update: %+v", got)
	}
	if got, _ := h.store.Machine(ctx, b.ID); got.DesiredVersion != "" {
		t.Fatalf("the other machine wants %q", got.DesiredVersion)
	}
	if err := h.store.SetDesiredVersion(ctx, gone.ID, "v0.2.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired machine: %v", err)
	}
	if err := h.store.SetDesiredVersion(ctx, "nosuchid", "v0.2.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown machine: %v", err)
	}

	n, err := h.store.SetDesiredVersionAll(ctx, "v0.3.0")
	if err != nil || n != 2 {
		t.Fatalf("SetDesiredVersionAll = %d, %v, want 2", n, err)
	}
	ms, err := h.store.Machines(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		want := "v0.3.0"
		if m.ID == gone.ID {
			want = ""
		}
		if m.DesiredVersion != want {
			t.Errorf("machine %s wants %q, want %q", m.ID, m.DesiredVersion, want)
		}
	}
}
