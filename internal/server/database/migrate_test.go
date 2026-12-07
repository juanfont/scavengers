package database

import (
	"os"
	"path/filepath"
	"testing"
)

// A database made before machines had a team opens with the current schema, and
// its machines get the empty team.
func TestMigrateMachineTeam(t *testing.T) {
	old, err := os.ReadFile("testdata/schema_before_team.sql")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := Open(path, string(old))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().Exec(`INSERT INTO machines (id, owner_email, class, created_at)
		VALUES ('m1', 'a@example.com', 'rtx4090-24g', CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var team string
	if err := db.DB().Get(&team, "SELECT team FROM machines WHERE id = 'm1'"); err != nil || team != "" {
		t.Fatalf("team = %q, %v", team, err)
	}
}

// A database made before admin holds opens with the current schema. Its
// machines are not held and the global hold is off.
func TestMigrateAdminHold(t *testing.T) {
	old, err := os.ReadFile("testdata/schema_before_hold.sql")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := Open(path, string(old))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().Exec(`INSERT INTO machines (id, owner_email, class, created_at, team)
		VALUES ('m1', 'a@example.com', 'rtx4090-24g', CURRENT_TIMESTAMP, 'team-a')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var held int
	if err := db.DB().Get(&held, "SELECT admin_hold_note IS NOT NULL FROM machines WHERE id = 'm1'"); err != nil || held != 0 {
		t.Fatalf("held = %d, %v", held, err)
	}
	var n int
	if err := db.DB().Get(&n, "SELECT COUNT(*) FROM settings"); err != nil || n != 0 {
		t.Fatalf("settings rows = %d, %v", n, err)
	}
}

func TestMigrateDesiredVersion(t *testing.T) {
	old, err := os.ReadFile("testdata/schema_before_update.sql")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := Open(path, string(old))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().Exec(`INSERT INTO machines (id, owner_email, class, created_at, team, admin_hold_note)
		VALUES ('m1', 'a@example.com', 'rtx4090-24g', CURRENT_TIMESTAMP, 'team-a', 'fan')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var row struct {
		Desired string `db:"desired_version"`
		Note    string `db:"admin_hold_note"`
	}
	if err := db.DB().Get(&row, "SELECT desired_version, admin_hold_note FROM machines WHERE id = 'm1'"); err != nil {
		t.Fatal(err)
	}
	if row.Desired != "" || row.Note != "fan" {
		t.Fatalf("after the update the machine has %+v", row)
	}
}
