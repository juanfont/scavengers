package gate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestMissingStateStartsShut(t *testing.T) {
	g, err := Load(filepath.Join(t.TempDir(), "gate.json"))
	if err != nil {
		t.Fatal(err)
	}
	if g.IsOpen() {
		t.Fatal("gate with no state file is open")
	}
	if err := g.Admit(Admission{ID: "c1"}); !errors.Is(err, ErrShut) {
		t.Fatalf("Admit on fresh gate = %v, want ErrShut", err)
	}
}

func TestCorruptStateStartsShut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gate.json")
	if err := os.WriteFile(p, []byte(`{"open":tru`), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Load(p)
	if err == nil {
		t.Fatal("expected an error for corrupt state")
	}
	if g.IsOpen() {
		t.Fatal("gate with corrupt state is open")
	}
}

func TestStateSurvivesReload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gate.json")
	g, _ := Load(p)
	if err := g.Open(); err != nil {
		t.Fatal(err)
	}
	g2, err := Load(p)
	if err != nil || !g2.IsOpen() {
		t.Fatalf("reloaded open gate: open=%v err=%v", g2.IsOpen(), err)
	}
	if _, err := g2.Shut("owner"); err != nil {
		t.Fatal(err)
	}
	g3, _ := Load(p)
	if g3.IsOpen() || g3.Reason() != "owner" {
		t.Fatalf("reloaded shut gate: open=%v reason=%q", g3.IsOpen(), g3.Reason())
	}
}

func TestOpenFailsClosedWhenStateUnwritable(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "gate.json")
	// A file where the directory should be makes every write fail.
	if err := os.WriteFile(filepath.Join(dir, "sub"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g, _ := Load(p)
	if err := g.Open(); err == nil {
		t.Fatal("Open succeeded with unwritable state")
	}
	if g.IsOpen() {
		t.Fatal("gate opened although its state could not be written")
	}
}

func TestShutReturnsInflight(t *testing.T) {
	g, _ := Load(filepath.Join(t.TempDir(), "gate.json"))
	_ = g.Open()
	for _, id := range []string{"a", "b", "c"} {
		if err := g.Admit(Admission{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	g.Settled("b")
	in, err := g.Shut("owner")
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 2 {
		t.Fatalf("inflight = %v, want a and c", in)
	}
	if err := g.Admit(Admission{ID: "d"}); !errors.Is(err, ErrShut) {
		t.Fatalf("Admit after Shut = %v", err)
	}
}

// Every admission that succeeds must either have happened before Shut, and be
// in the set Shut returns, or not happen at all.
func TestNoAdmissionEscapesShut(t *testing.T) {
	for round := range 200 {
		g, _ := Load(filepath.Join(t.TempDir(), "gate.json"))
		_ = g.Open()
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			admitted = map[string]bool{}
		)
		start := make(chan struct{})
		for i := range 16 {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				for j := range 50 {
					id := fmt.Sprintf("%d-%d", i, j)
					if g.Admit(Admission{ID: id}) == nil {
						mu.Lock()
						admitted[id] = true
						mu.Unlock()
					}
				}
			}(i)
		}
		close(start)
		in, _ := g.Shut("owner")
		wg.Wait()
		returned := map[string]bool{}
		for _, a := range in {
			returned[a.ID] = true
		}
		for id := range admitted {
			if !returned[id] {
				t.Fatalf("round %d: %s admitted but not reported by Shut", round, id)
			}
		}
	}
}
