// Package machine owns the agent's persisted holds and drives the gate from
// them. The gate is open only while the derived phase is Lending, and every
// change is saved before it takes effect.
package machine

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// Cooldown is the quiet time after the owner leaves before lending resumes.
const Cooldown = 10 * time.Minute

const (
	hostJobNote = "host job"
	sessionNote = "session"
)

// Machine is safe for concurrent use.
type Machine struct {
	mu       sync.Mutex
	path     string
	g        *gate.Gate
	clock    func() time.Time
	st       state.State
	sessions map[string]struct{}
	nextID   int
	started  bool
	// carried is true while a session Owner hold was loaded from disk, or
	// after HoldOwner. Only Release or ClearHold(Owner) ends it, not a new
	// session or host jobs ending. A hold loaded with host jobs is not
	// carried if host jobs set it.
	carried bool
	// dirty is true after a failed save, until a save succeeds. The gate
	// stays shut meanwhile.
	dirty bool
}

// New loads the state at path. A missing file starts from an empty state. A
// corrupt one is renamed to path.corrupt and sets the UnknownState hold.
// Either way the result is saved, and the gate stays shut until Start. It
// errors only if the state cannot be saved.
func New(path string, g *gate.Gate, clock func() time.Time) (*Machine, error) {
	m := &Machine{path: path, g: g, clock: clock, sessions: map[string]struct{}{}}
	g.Shut()
	st, err := state.Load(path)
	switch {
	case err == nil:
		m.st = st
		// An Owner hold that host jobs set is a host-job hold and clears
		// when they end. Any other Owner hold is carried.
		h, owner := st.Holds[state.Owner]
		m.carried = owner && (len(st.HostJobs) == 0 || h.Note != hostJobNote)
		if m.st.Holds == nil {
			m.st.Holds = map[state.Reason]state.Hold{}
		}
		return m, nil
	case isMissing(err):
		m.st = state.State{Holds: map[state.Reason]state.Hold{}}
	default:
		// Keep the corrupt file for a look, over any older one. If it
		// cannot be kept, the note says so and it is replaced anyway: the
		// replacement holds the machine.
		note := err.Error()
		if rerr := os.Rename(path, path+".corrupt"); rerr != nil {
			note += ", not kept: " + rerr.Error()
		} else {
			note += ", kept as " + path + ".corrupt"
		}
		m.st = state.State{Holds: map[state.Reason]state.Hold{
			state.UnknownState: {Since: clock(), Note: note},
		}}
	}
	if err := state.Save(path, m.st); err != nil {
		return nil, fmt.Errorf("save initial state: %w", err)
	}
	return m, nil
}

// Start opens the gate if the phase is Lending.
func (m *Machine) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.started = true
	m.syncGate()
}

// Tick re-evaluates the phase, for the passing of cooldown.
func (m *Machine) Tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirty && state.Save(m.path, m.st) == nil {
		m.dirty = false
	}
	m.syncGate()
}

// SetHold records a hold and shuts the gate.
func (m *Machine) SetHold(r state.Reason, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	setHold(&next, r, note, m.clock())
	return m.commit(next)
}

// ClearHold removes a hold. The gate opens only if nothing else holds.
func (m *Machine) ClearHold(r state.Reason) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	delete(next.Holds, r)
	if err := m.commit(next); err != nil {
		return err
	}
	if r == state.Owner {
		m.carried = false
	}
	return nil
}

// HoldOwner sets the Owner hold as an explicit owner command. It behaves
// like a carried hold: only Release or ClearHold(Owner) clears it, not
// sessions or host jobs ending, and it is carried across a restart. An
// existing Owner hold keeps its start time and takes the new note.
func (m *Machine) HoldOwner(note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	if next.Holds == nil {
		next.Holds = map[state.Reason]state.Hold{}
	}
	h, ok := next.Holds[state.Owner]
	if !ok {
		h.Since = m.clock()
	}
	h.Note = note
	next.Holds[state.Owner] = h
	err := m.commit(next)
	// A failed save still keeps the hold in memory, so mark it carried
	// whenever it is there.
	if _, ok := m.st.Holds[state.Owner]; ok {
		m.carried = true
	}
	return err
}

// BeginSession registers an owner session and sets the Owner hold. A
// host-job hold becomes a session hold, keeping its start time, so a
// restart, which loses the session, keeps the hold until release.
func (m *Machine) BeginSession() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	id := fmt.Sprintf("s%d", m.nextID)
	next := m.cloneLocked()
	switch h, ok := next.Holds[state.Owner]; {
	case !ok:
		setHold(&next, state.Owner, sessionNote, m.clock())
	case h.Note == hostJobNote:
		h.Note = sessionNote
		next.Holds[state.Owner] = h
	}
	if err := m.commit(next); err != nil {
		return "", err
	}
	m.sessions[id] = struct{}{}
	return id, nil
}

// EndSession ends a session. The last one out, with no host job running,
// clears the Owner hold and starts cooldown. With host jobs running, a
// session hold that is not carried goes back to a host-job hold.
func (m *Machine) EndSession(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; !ok {
		return fmt.Errorf("unknown session %q", id)
	}
	next := m.cloneLocked()
	if len(m.sessions) == 1 && !m.carried {
		if len(next.HostJobs) == 0 {
			m.endOwnerLocked(&next)
		} else if h, ok := next.Holds[state.Owner]; ok && h.Note == sessionNote {
			h.Note = hostJobNote
			next.Holds[state.Owner] = h
		}
	}
	if err := m.commit(next); err != nil {
		return err
	}
	delete(m.sessions, id)
	return nil
}

// Release gives the machine back: it clears the Owner hold, drops sessions
// and host jobs, and starts cooldown.
func (m *Machine) Release() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	next.HostJobs = nil
	m.endOwnerLocked(&next)
	if err := m.commit(next); err != nil {
		return err
	}
	clear(m.sessions)
	m.carried = false
	return nil
}

// SetHostJobs records owner processes running outside a session. A non-empty
// list sets the Owner hold. When a non-empty list goes empty with no session
// open, the hold clears and cooldown starts. An empty list over an empty list
// changes nothing, so a hold kept across a restart is not dropped.
func (m *Machine) SetHostJobs(jobs []state.HostJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	had := len(next.HostJobs) > 0
	next.HostJobs = slices.Clone(jobs)
	switch {
	case len(jobs) > 0:
		if _, ok := next.Holds[state.Owner]; !ok {
			setHold(&next, state.Owner, hostJobNote, m.clock())
		}
	case had && len(m.sessions) == 0 && !m.carried:
		m.endOwnerLocked(&next)
	}
	return m.commit(next)
}

// Phase derives the current phase.
func (m *Machine) Phase(reclaiming bool) state.Phase {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st.Phase(m.clock(), reclaiming)
}

// Snapshot returns a copy of the persisted state.
func (m *Machine) Snapshot() state.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cloneLocked()
}

func (m *Machine) endOwnerLocked(next *state.State) {
	delete(next.Holds, state.Owner)
	next.CooldownUntil = m.clock().Add(Cooldown)
}

func (m *Machine) cloneLocked() state.State {
	return state.State{
		Holds:         maps.Clone(m.st.Holds),
		CooldownUntil: m.st.CooldownUntil,
		HostJobs:      slices.Clone(m.st.HostJobs),
	}
}

// commit saves next, then applies it. If the save fails the gate shuts and
// stays shut until a later save succeeds. Next is adopted in memory only if
// it is at least as restrictive as the current state (it keeps every current
// hold), so a failed save never drops a hold or starts a cooldown that was
// not persisted. The error is returned.
func (m *Machine) commit(next state.State) error {
	if err := state.Save(m.path, next); err != nil {
		m.dirty = true
		if keepsHolds(m.st, next) {
			m.st = next
		}
		m.g.Shut()
		return fmt.Errorf("save state: %w", err)
	}
	m.dirty = false
	m.st = next
	m.syncGate()
	return nil
}

func keepsHolds(cur, next state.State) bool {
	for r := range cur.Holds {
		if _, ok := next.Holds[r]; !ok {
			return false
		}
	}
	return true
}

func (m *Machine) syncGate() {
	if m.started && !m.dirty && m.st.Phase(m.clock(), false) == state.Lending {
		m.g.Open()
		return
	}
	m.g.Shut()
}

func setHold(s *state.State, r state.Reason, note string, now time.Time) {
	if s.Holds == nil {
		s.Holds = map[state.Reason]state.Hold{}
	}
	s.Holds[r] = state.Hold{Since: now, Note: note}
}

func isMissing(err error) bool { return errors.Is(err, os.ErrNotExist) }
