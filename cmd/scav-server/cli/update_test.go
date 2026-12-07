package cli

import (
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/update/updatetest"
	"github.com/juanfont/scavengers/internal/version"
)

// machine update asks one machine, or every one, to run this build's scav,
// and refuses when it carries no signed scav of its own version.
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

	// A build that carries no signed scav has nothing to update to.
	for _, args := range [][]string{{ids[0]}, {"--all"}} {
		_, _, err := runCLI(t, append([]string{"machine", "update", "-c", path}, args...)...)
		if err == nil || err.Error() != "this server carries no signed scav to update to" {
			t.Fatalf("update %v with nothing carried: %v", args, err)
		}
	}

	const v = "v0.2.0"
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = v
	rel := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(rel, updatetest.Scav(t, v), 0o755); err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA87().SignatureSize()))
	if err := os.WriteFile(rel+".sig", []byte(sig), 0o644); err != nil {
		t.Fatal(err)
	}
	// A carried scav of another version is not offered either.
	version.Version = "v0.3.0"
	if _, _, err := runCLI(t, "machine", "update", ids[0], "-c", path, "--agent-release", rel); err == nil ||
		err.Error() != "this server carries no signed scav to update to" {
		t.Fatalf("update with a carried scav of another version: %v", err)
	}
	version.Version = v

	out, _, err := runCLI(t, "machine", "update", ids[0], "-c", path, "--agent-release", rel)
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

	out, _, err = runCLI(t, "machine", "update", "--all", "-c", path, "--agent-release", rel)
	if want := "2 machines will update to " + v + "\n"; err != nil || out != want {
		t.Fatalf("machine update --all = %q, %v, want %q", out, err, want)
	}
	if got := desired(); got[ids[0]] != v || got[ids[1]] != v {
		t.Fatalf("after --all: %v", got)
	}

	for _, args := range [][]string{{"machine", "update", "-c", path}, {"machine", "update", ids[0], "--all", "-c", path, "--agent-release", rel}} {
		if _, _, err := runCLI(t, args...); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Errorf("%v: %v, want an error naming --all", args, err)
		}
	}
	if _, _, err := runCLI(t, "machine", "update", "nosuchid", "-c", path, "--agent-release", rel); err == nil ||
		err.Error() != "machine nosuchid does not exist or is retired" {
		t.Errorf("update of an unknown machine: %v", err)
	}
}
