package tailnet

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// join brings up a tsnet node called hostname with key and returns the error of
// Up. The node is closed when the test ends.
func join(t *testing.T, c Config, hostname, key string, timeout time.Duration) error {
	t.Helper()
	ts := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), hostname),
		Hostname:   hostname,
		ControlURL: c.ServerURL,
		AuthKey:    key,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	t.Cleanup(func() { ts.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := ts.Up(ctx)
	return err
}

// expiredByKey reports, for each node registered with keyID, whether it is expired.
func expiredByKey(tn *Tailnet, keyID uint64) []bool {
	var out []bool
	for _, nv := range tn.app.GetState().ListNodes().All() {
		if id := nv.AuthKeyID(); id.Valid() && id.Get() == keyID {
			out = append(out, nv.IsExpired())
		}
	}
	return out
}

// ExpireByKey expires the nodes that registered with the key, whatever hostname
// they report, and leaves nodes of other keys alone, whatever theirs.
func TestExpireByKey(t *testing.T) {
	c := testConfig(t, t.TempDir())
	tn := startTailnet(t, c)
	ctx := context.Background()

	keyA, idA, err := tn.NodeKeyID(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	keyB, idB, err := tn.NodeKeyID(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if idA == 0 || idA == idB {
		t.Fatalf("key ids %d and %d", idA, idB)
	}

	// A's install reports some other hostname; B's reports the name A was given.
	if err := join(t, c, "renamed-box", keyA, 60*time.Second); err != nil {
		t.Fatalf("join with key A: %v", err)
	}
	if err := join(t, c, "scav-m-1", keyB, 60*time.Second); err != nil {
		t.Fatalf("join with key B: %v", err)
	}

	if err := tn.ExpireByKey(ctx, idA); err != nil {
		t.Fatal(err)
	}
	if got := expiredByKey(tn, idA); len(got) != 1 || !got[0] {
		t.Fatalf("nodes of key A expired %v, want [true]", got)
	}
	if got := expiredByKey(tn, idB); len(got) != 1 || got[0] {
		t.Fatalf("nodes of key B expired %v, want [false]", got)
	}

	// Again is fine, and so is a key that never existed.
	if err := tn.ExpireByKey(ctx, idA); err != nil {
		t.Fatalf("second ExpireByKey: %v", err)
	}
	if err := tn.ExpireByKey(ctx, 999999); err != nil {
		t.Fatalf("ExpireByKey of an unknown key: %v", err)
	}
}

// A key revoked before anyone used it cannot register a node afterwards.
func TestExpireByKeyUnusedKey(t *testing.T) {
	c := testConfig(t, t.TempDir())
	tn := startTailnet(t, c)
	ctx := context.Background()

	key, id, err := tn.NodeKeyID(ctx, false, []string{TagNode}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := tn.ExpireByKey(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := join(t, c, "late-box", key, 20*time.Second); err == nil {
		t.Fatal("a revoked key registered a node")
	}
	if got := expiredByKey(tn, id); len(got) != 0 {
		t.Fatalf("revoked key has nodes %v", got)
	}
}
