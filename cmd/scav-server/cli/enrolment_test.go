package cli

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

func TestApprove(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	m, _, err := enrol.New(db.DB(), enrol.Config{Classes: []string{"rtx4090-24g"}}).CreateMachine(ctx, "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve(ctx, db, m.ID); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("approve with nothing pending: %v", err)
	}
	if _, err := db.DB().Exec(`INSERT INTO incarnations
		(id, machine_id, seq, node_name, public_key, pod_cidr, state, created_at)
		VALUES ('i1', ?, 1, ?, x'01', '10.40.0.0/24', 'pending', CURRENT_TIMESTAMP)`, m.ID, "scav-"+m.ID+"-1"); err != nil {
		t.Fatal(err)
	}
	inc, err := approve(ctx, db, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if inc.NodeName != "scav-"+m.ID+"-1" || inc.State != enrol.StateActive {
		t.Fatalf("approved %+v", inc)
	}
	var n int
	if err := db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE action = 'incarnation.approve' AND resource_id = ?", inc.NodeName); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d audit entries, want 1", n)
	}
}
