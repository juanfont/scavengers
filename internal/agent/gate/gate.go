// Package gate is the execution barrier between the owner of a machine and
// borrowed containers.
//
// The gate is either open or shut. Every tenant container start asks Admit,
// which answers under the same mutex that Shut takes, so a start can never
// interleave with shutting the gate: it was either admitted before the gate
// shut, and is then in the in-flight set Shut returns, or it is refused.
//
// The gate is purely in memory and a new gate is shut. What survives a
// restart is the business of the agent's persisted state.
package gate

import (
	"errors"
	"sort"
	"sync"
	"time"
)

// ErrShut is returned by Admit when the gate is shut.
var ErrShut = errors.New("gate: shut")

// Admission is a container start the gate let through and that has not been
// seen running or gone yet.
type Admission struct {
	ID        string    `json:"id"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	PodUID    string    `json:"podUID,omitempty"`
	At        time.Time `json:"at"`
}

// Gate is safe for concurrent use.
type Gate struct {
	mu       sync.Mutex
	open     bool
	inflight map[string]Admission
	now      func() time.Time
}

// New returns a shut gate.
func New() *Gate {
	return &Gate{inflight: map[string]Admission{}, now: time.Now}
}

// IsOpen reports whether the gate is open.
func (g *Gate) IsOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

// Admit lets a tenant container start through if the gate is open, and
// records it as in flight. It returns ErrShut otherwise.
func (g *Gate) Admit(a Admission) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return ErrShut
	}
	if a.At.IsZero() {
		a.At = g.now()
	}
	g.inflight[a.ID] = a
	return nil
}

// Check reports whether the gate is open without recording anything. It is
// for a second barrier closer to exec, which must not add in-flight entries.
func (g *Gate) Check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return ErrShut
	}
	return nil
}

// Settled removes an admission once its container is seen running, exited
// or gone. Running containers are the kill step's business from then on.
func (g *Gate) Settled(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.inflight, id)
}

// Inflight returns the admissions not yet settled, oldest first.
func (g *Gate) Inflight() []Admission {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inflightLocked()
}

func (g *Gate) inflightLocked() []Admission {
	out := make([]Admission, 0, len(g.inflight))
	for _, a := range g.inflight {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// Shut closes the gate and returns the admissions still in flight, which the
// caller must wait for and kill.
func (g *Gate) Shut() []Admission {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open = false
	return g.inflightLocked()
}

// Open opens the gate.
func (g *Gate) Open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open = true
}
