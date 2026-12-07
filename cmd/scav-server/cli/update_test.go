package cli

import (
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/version"
)

// machine update asks one machine, or every one, to run this build's scav.
func TestMachineUpdate(t *testing.T) {
	path := writeConfig(t)
	for range 2 {
		if _, _, err := runCLI(t, "machine", "add", "--owner", "owner@example.com", "--class", "rtx4090-24g", "-c", path); err != nil {
			t.Fatal(err)
		}
	}
	db := openConfigDB(t, path)
	var ids []string
	if err := db.DB().Select(&ids, "SELECT id FROM machines ORDER BY id"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	v := version.String()

	out, _, err := runCLI(t, "machine", "update", ids[0], "-c", path)
	if want := "machine " + ids[0] + " will update to " + v + "\n"; err != nil || out != want {
		t.Fatalf("machine update = %q, %v, want %q", out, err, want)
	}
	desired := func() map[string]string {
		db := openConfigDB(t, path)
		defer db.Close()
		ms, err := enrol.New(db.DB(), enrol.Config{}).Machines(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, m := range ms {
			got[m.ID] = m.DesiredVersion
		}
		return got
	}
	if got := desired(); got[ids[0]] != v || got[ids[1]] != "" {
		t.Fatalf("after one update: %v", got)
	}
	db = openConfigDB(t, path)
	if n := auditCount(t, db, "machine.update", ids[0]); n != 1 {
		t.Fatalf("%d machine.update audit entries, want 1", n)
	}
	db.Close()

	out, _, err = runCLI(t, "machine", "update", "--all", "-c", path)
	if want := "2 machines will update to " + v + "\n"; err != nil || out != want {
		t.Fatalf("machine update --all = %q, %v, want %q", out, err, want)
	}
	if got := desired(); got[ids[0]] != v || got[ids[1]] != v {
		t.Fatalf("after --all: %v", got)
	}

	for _, args := range [][]string{{"machine", "update", "-c", path}, {"machine", "update", ids[0], "--all", "-c", path}} {
		if _, _, err := runCLI(t, args...); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Errorf("%v: %v, want an error naming --all", args, err)
		}
	}
	if _, _, err := runCLI(t, "machine", "update", "nosuchid", "-c", path); err == nil ||
		err.Error() != "machine nosuchid does not exist or is retired" {
		t.Errorf("update of an unknown machine: %v", err)
	}
}
