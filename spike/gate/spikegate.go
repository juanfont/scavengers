// Package gate is the execution barrier between the owner of a machine and
// borrowed containers.
//
// The gate is either open or shut. Every tenant container start asks Admit,
// which answers under the same mutex that Shut takes, so a start can never
// interleave with shutting the gate: it was either admitted before the gate
// shut, and is then in the in-flight set Shut returns, or it is refused.
//
// The state is written to disk before it takes effect. A gate whose state
// file is missing or unreadable starts shut.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	At        time.Time `json:"at"`
}

type state struct {
	Open    bool      `json:"open"`
	Reason  string    `json:"reason,omitempty"`
	Changed time.Time `json:"changed"`
}

// Gate is safe for concurrent use.
type Gate struct {
	mu       sync.Mutex
	path     string
	st       state
	inflight map[string]Admission
	now      func() time.Time
}

// Load reads the gate state from path. A missing or corrupt file yields a
// shut gate, never an open one.
func Load(path string) (*Gate, error) {
	g := &Gate{
		path:     path,
		inflight: map[string]Admission{},
		now:      time.Now,
		st:       state{Open: false, Reason: "no state"},
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return g, nil
	case err != nil:
		return g, fmt.Errorf("gate: reading state, starting shut: %w", err)
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return g, fmt.Errorf("gate: corrupt state, starting shut: %w", err)
	}
	g.st = st
	return g, nil
}

// IsOpen reports whether the gate is open.
func (g *Gate) IsOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.st.Open
}

// Admit lets a tenant container start through if the gate is open, and
// records it as in flight. It returns ErrShut otherwise.
func (g *Gate) Admit(a Admission) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.st.Open {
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
	if !g.st.Open {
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
// caller must wait for and kill. The gate shuts in memory even if writing the
// state fails; the error is still returned.
func (g *Gate) Shut(reason string) ([]Admission, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := state{Open: false, Reason: reason, Changed: g.now()}
	err := write(g.path, next)
	g.st = next
	return g.inflightLocked(), err
}

// Open opens the gate. The new state is written first; if that fails the
// gate stays shut.
func (g *Gate) Open() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := state{Open: true, Changed: g.now()}
	if err := write(g.path, next); err != nil {
		return err
	}
	g.st = next
	return nil
}

// Reason is why the gate is shut, or "" when it is open.
func (g *Gate) Reason() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.st.Open {
		return ""
	}
	return g.st.Reason
}

func write(path string, st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".gate-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
