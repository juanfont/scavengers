package gate

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestNewIsShut(t *testing.T) {
	g := New()
	if g.IsOpen() {
		t.Fatal("new gate is open")
	}
	if err := g.Admit(Admission{ID: "c1"}); !errors.Is(err, ErrShut) {
		t.Fatalf("Admit on new gate = %v, want ErrShut", err)
	}
	if err := g.Check(); !errors.Is(err, ErrShut) {
		t.Fatalf("Check on new gate = %v, want ErrShut", err)
	}
}

func TestShutReturnsInflight(t *testing.T) {
	g := New()
	g.Open()
	for _, id := range []string{"a", "b", "c"} {
		if err := g.Admit(Admission{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	g.Settled("b")
	in := g.Shut()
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
		g := New()
		g.Open()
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
		in := g.Shut()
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
