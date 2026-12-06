package cli

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

var testCfg = &types.Config{
	Classes: []string{"rtx4090-24g"},
	Teams:   []types.Team{{Name: "team-a"}, {Name: "team-b"}},
}

func testDB(t *testing.T) *database.Database {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func auditCount(t *testing.T, db *database.Database, action, resource string) int {
	t.Helper()
	var n int
	if err := db.DB().Get(&n, "SELECT COUNT(*) FROM audit_log WHERE action = ? AND resource_id = ?", action, resource); err != nil {
		t.Fatal(err)
	}
	return n
}

// machine add stores the owner's email in lower case, so the owner sees the
// machine whatever case their identity provider uses.
func TestAddMachineOwnerCase(t *testing.T) {
	db := testDB(t)
	m, _, err := addMachine(context.Background(), db, testCfg, "Owner@Example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	if m.OwnerEmail != "owner@example.com" {
		t.Fatalf("owner %q", m.OwnerEmail)
	}
}

func TestMachineToken(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := issueToken(ctx, db, m.ID)
	if err != nil || tok == "" {
		t.Fatalf("issueToken = %q, %v", tok, err)
	}
	if n := auditCount(t, db, "machine.token", m.ID); n != 1 {
		t.Fatalf("%d machine.token audit entries, want 1", n)
	}
	if _, err := issueToken(ctx, db, "nosuchid"); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("token for an unknown machine: %v", err)
	}
}

func TestMachineRetire(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	node := "scav-" + m.ID + "-1"
	if _, err := db.DB().Exec(`INSERT INTO incarnations
		(id, machine_id, seq, node_name, public_key, pod_cidr, state, created_at)
		VALUES ('i1', ?, 1, ?, x'01', '10.40.0.0/24', 'active', CURRENT_TIMESTAMP)`, m.ID, node); err != nil {
		t.Fatal(err)
	}
	retired, err := retireMachine(ctx, db, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) != 1 || retired[0] != node {
		t.Fatalf("retired %v, want [%s]", retired, node)
	}
	inc, err := enrol.New(db.DB(), enrol.Config{}).IncarnationByNode(ctx, node)
	if err != nil || inc.State != enrol.StateRetired {
		t.Fatalf("%s is %+v, %v, want retired", node, inc, err)
	}
	if n := auditCount(t, db, "machine.retire", m.ID); n != 1 {
		t.Fatalf("%d machine.retire audit entries, want 1", n)
	}
	if _, err := issueToken(ctx, db, m.ID); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("token for a retired machine: %v", err)
	}
	// Retiring again is fine and retires nothing new.
	if retired, err := retireMachine(ctx, db, m.ID); err != nil || len(retired) != 0 {
		t.Fatalf("second retire = %v, %v", retired, err)
	}
	if _, err := retireMachine(ctx, db, "nosuchid"); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("retire of an unknown machine: %v", err)
	}
}

func TestAddMachineTeam(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "team-a")
	if err != nil || m.Team != "team-a" {
		t.Fatalf("addMachine = %+v, %v", m, err)
	}
	if _, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "team-z"); !errors.Is(err, enrol.ErrBadRequest) {
		t.Fatalf("unknown team: %v", err)
	}
	if _, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "h100-80g", ""); !errors.Is(err, enrol.ErrBadRequest) {
		t.Fatalf("unknown class: %v", err)
	}
}

func TestSetTeamCommand(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := setTeam(ctx, db, testCfg, m.ID, "team-b"); err != nil {
		t.Fatal(err)
	}
	var team string
	if err := db.DB().Get(&team, "SELECT team FROM machines WHERE id = ?", m.ID); err != nil || team != "team-b" {
		t.Fatalf("team = %q, %v", team, err)
	}
	if n := auditCount(t, db, "machine.team", m.ID); n != 1 {
		t.Fatalf("%d machine.team audit entries, want 1", n)
	}
	if err := setTeam(ctx, db, testCfg, m.ID, "team-z"); !errors.Is(err, enrol.ErrBadRequest) {
		t.Fatalf("unknown team: %v", err)
	}
	if err := setTeam(ctx, db, testCfg, "nosuchid", "team-a"); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("unknown machine: %v", err)
	}
}
