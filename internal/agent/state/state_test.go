package state

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestPhase(t *testing.T) {
	now := time.Unix(1000, 0)
	cases := []struct {
		name       string
		s          State
		reclaiming bool
		want       Phase
	}{
		{"empty", State{}, false, Lending},
		{"reclaiming", State{}, true, Reclaiming},
		{"owner hold", State{Holds: map[Reason]Hold{Owner: {}}}, false, OwnerHeld},
		{"cooldown running", State{CooldownUntil: now.Add(time.Minute)}, false, Cooldown},
		{"cooldown over", State{CooldownUntil: now.Add(-time.Second)}, false, Lending},
		{"owner and admin", State{Holds: map[Reason]Hold{Owner: {}, Admin: {}}}, false, Quarantined},
		{"verify failed", State{Holds: map[Reason]Hold{VerifyFailed: {}}}, false, Quarantined},
		{"unknown state", State{Holds: map[Reason]Hold{UnknownState: {}}}, false, Quarantined},
		{"owner hold beats cooldown", State{Holds: map[Reason]Hold{Owner: {}}, CooldownUntil: now.Add(time.Minute)}, false, OwnerHeld},
		{"quarantine beats reclaiming", State{Holds: map[Reason]Hold{GPUUnreadable: {}}}, true, Quarantined},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.s.Phase(now, c.reclaiming); got != c.want {
				t.Fatalf("Phase = %q, want %q", got, c.want)
			}
		})
	}
}

func TestLoadMissingIsError(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "state.json"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want ErrNotExist", err)
	}
}

func TestLoadCorruptIsError(t *testing.T) {
	for _, content := range []string{"", "{not json", `{"Holds": 3}`} {
		p := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("content %q: err = %v, want non-ErrNotExist error", content, err)
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	want := State{
		Holds: map[Reason]Hold{
			Owner:        {Since: time.Unix(500, 0).UTC(), Note: "exec"},
			UnhealthyGPU: {Since: time.Unix(600, 0).UTC()},
		},
		CooldownUntil: time.Unix(2000, 0).UTC(),
		HostJobs:      []HostJob{{PID: 42, StartTime: 123456}},
	}
	p := filepath.Join(t.TempDir(), "sub", "state.json")
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestSaveFailureLeavesOldFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	old := State{Holds: map[Reason]Hold{Admin: {Note: "old"}}}
	if err := Save(p, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })

	if err := Save(p, State{}); err == nil {
		t.Fatal("Save in unwritable dir returned nil")
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, old) {
		t.Fatalf("old file changed: %+v", got)
	}
}

func TestLoadNullIsCorrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want corrupt error", err)
	}
}
