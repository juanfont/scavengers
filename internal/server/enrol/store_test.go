package enrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func (f *fakeKeys) NodeKey(_ context.Context, reusable bool, tags []string, ttl time.Duration) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	f.calls = append(f.calls, keyCall{reusable, tags, ttl})
	return fmt.Sprintf("hskey-auth-%d", len(f.calls)), nil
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
	db    *database.Database
	store *Store
	keys  *fakeKeys
	boot  *fakeBoot
	now   time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h := &harness{
		db:   db,
		keys: &fakeKeys{},
		boot: &fakeBoot{},
		now:  time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
	}
	h.store = New(db.DB(), Config{
		Keys:            h.keys,
		Bootstrap:       h.boot,
		ServerTailnetIP: "100.64.0.1",
		Now:             func() time.Time { return h.now },
	})
	return h
}

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (h *harness) machine(t *testing.T) (Machine, string) {
	t.Helper()
	m, token, err := h.store.CreateMachine(context.Background(), "owner@example.com", "rtx4090-24g")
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
		PodCIDR:         "10.42.0.0/24",
		TailnetKey:      "hskey-auth-1",
		ServerTailnetIP: "100.64.0.1",
		K3sToken:        "abc001.secretsecret0000",
		APIAddress:      "198.18.0.1:6443",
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
	if inc.State != "pending" || inc.BootID != "abc001" || inc.Seq != 1 || inc.PodCIDR != "10.42.0.0/24" {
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
	if resp2.NodeName != "scav-"+m.ID+"-2" || resp2.PodCIDR != "10.42.1.0/24" {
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
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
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

// A /16 holds 256 /24s. Each incarnation gets its own and keeps it for good, even
// once retired, so the 257th enrolment finds none left.
func TestPodRangesUnique(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	m, _ := h.machine(t)
	cluster := netip.MustParsePrefix("10.42.0.0/16")

	seen := map[string]bool{}
	for i := range 256 {
		token, err := h.store.IssueToken(ctx, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.store.Enrol(ctx, joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
		if err != nil {
			t.Fatalf("enrol %d: %v", i, err)
		}
		p, err := netip.ParsePrefix(resp.PodCIDR)
		if err != nil {
			t.Fatal(err)
		}
		if p.Bits() != 24 || !cluster.Contains(p.Addr()) || p.Masked() != p {
			t.Fatalf("pod range %s is not a /24 in %s", p, cluster)
		}
		if seen[resp.PodCIDR] {
			t.Fatalf("pod range %s handed out twice", resp.PodCIDR)
		}
		seen[resp.PodCIDR] = true

		// Retire half of them along the way.
		if i%2 == 0 {
			if _, err := h.db.DB().Exec("UPDATE incarnations SET state = 'retired', tombstoned_at = ? WHERE pod_cidr = ?", h.now, resp.PodCIDR); err != nil {
				t.Fatal(err)
			}
		}
	}

	token, err := h.store.IssueToken(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.store.Enrol(ctx, joinproto.EnrolRequest{Token: token, PublicKey: newKey(t)})
	if !errors.Is(err, ErrNoPodRange) {
		t.Fatalf("enrol 257: %v, want ErrNoPodRange", err)
	}
	// Running out does not use up the token.
	var used int
	if err := h.db.DB().Get(&used, "SELECT COUNT(*) FROM join_tokens WHERE used_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if used != 256 {
		t.Fatalf("%d used tokens, want 256", used)
	}
}

func TestMachines(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a, _, err := h.store.CreateMachine(ctx, "a@example.com", "rtx4090-24g")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.store.CreateMachine(ctx, "b@example.com", "a100-80g"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "RTX4090", "rtx 4090", "-x", strings.Repeat("a", 64)} {
		if _, _, err := h.store.CreateMachine(ctx, "a@example.com", bad); !errors.Is(err, ErrBadRequest) {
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
}
