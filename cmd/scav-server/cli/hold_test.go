package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

func TestMachineHold(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m, _, err := addMachine(ctx, db, testCfg, "owner@example.com", "rtx4090-24g", "team-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := holdMachine(ctx, db, m.ID, "disk swap", true); err != nil {
		t.Fatal(err)
	}
	got, err := enrol.New(db.DB(), enrol.Config{}).Machine(ctx, m.ID)
	if err != nil || !got.AdminHold || got.AdminNote != "disk swap" {
		t.Fatalf("after hold: %+v, %v", got, err)
	}
	if n := auditCount(t, db, "machine.hold", m.ID); n != 1 {
		t.Fatalf("%d machine.hold audit entries, want 1", n)
	}
	if err := holdMachine(ctx, db, m.ID, "", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := enrol.New(db.DB(), enrol.Config{}).Machine(ctx, m.ID); got.AdminHold {
		t.Fatalf("after release: %+v", got)
	}
	if n := auditCount(t, db, "machine.release", m.ID); n != 1 {
		t.Fatalf("%d machine.release audit entries, want 1", n)
	}
	if err := holdMachine(ctx, db, "nosuchid", "x", true); !errors.Is(err, enrol.ErrNotFound) {
		t.Fatalf("hold of an unknown machine: %v", err)
	}
}

func TestHoldAll(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if err := holdAll(ctx, db, true); err != nil {
		t.Fatal(err)
	}
	if on, err := enrol.New(db.DB(), enrol.Config{}).GlobalHold(ctx); err != nil || !on {
		t.Fatalf("GlobalHold = %v, %v", on, err)
	}
	if n := auditCount(t, db, "hold.all", "global_hold"); n != 1 {
		t.Fatalf("%d hold.all audit entries, want 1", n)
	}
	if err := holdAll(ctx, db, false); err != nil {
		t.Fatal(err)
	}
	if on, err := enrol.New(db.DB(), enrol.Config{}).GlobalHold(ctx); err != nil || on {
		t.Fatalf("GlobalHold = %v, %v", on, err)
	}
	if n := auditCount(t, db, "release.all", "global_hold"); n != 1 {
		t.Fatalf("%d release.all audit entries, want 1", n)
	}
}

// The commands print plain messages, and hold and release without --all are
// refused.
func TestHoldCommands(t *testing.T) {
	path := writeConfig(t)
	if _, _, err := runCLI(t, "machine", "add", "--owner", "owner@example.com", "--class", "rtx4090-24g", "-c", path); err != nil {
		t.Fatal(err)
	}
	db := openConfigDB(t, path)
	var id string
	if err := db.DB().Get(&id, "SELECT id FROM machines"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"machine", "hold", id, "--note", "disk swap", "-c", path}, "machine " + id + " held: disk swap\n"},
		{[]string{"machine", "release", id, "-c", path}, "machine " + id + " released\n"},
		{[]string{"hold", "--all", "-c", path}, "all admissions held\n"},
		{[]string{"release", "--all", "-c", path}, "admissions released\n"},
	} {
		out, _, err := runCLI(t, c.args...)
		if err != nil || out != c.want {
			t.Errorf("%v = %q, %v, want %q", c.args, out, err, c.want)
		}
	}
	for _, args := range [][]string{{"hold", "-c", path}, {"release", "-c", path}} {
		if _, _, err := runCLI(t, args...); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Errorf("%v: %v, want an error naming --all", args, err)
		}
	}
	if _, _, err := runCLI(t, "machine", "hold", "nosuchid", "--note", "x", "-c", path); err == nil ||
		err.Error() != "machine nosuchid does not exist or is retired" {
		t.Errorf("hold of an unknown machine: %v", err)
	}
}

func openConfigDB(t *testing.T, configPath string) *database.Database {
	t.Helper()
	db, _, err := openDBAt(configPath)
	if err != nil {
		t.Fatal(err)
	}
	return db
}
