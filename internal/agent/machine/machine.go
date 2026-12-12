// Package machine owns the agent's persisted holds and drives the gate from
// them. The gate is open only while the derived phase is Lending, and every
// change is saved before it takes effect.
package machine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// Cooldown is the default quiet time after the owner leaves before lending
// resumes.
const Cooldown = 10 * time.Minute

// exchangeSaveEvery bounds how often a report exchange alone is written to
// disk. A LastExchange read back after a restart may be this much older than
// the real one, which only sets unreconciled-work sooner.
const exchangeSaveEvery = time.Minute

// Option configures a Machine.
type Option func(*Machine)

// WithCooldown sets the cooldown, Cooldown by default.
func WithCooldown(d time.Duration) Option {
	return func(m *Machine) { m.cooldown = d }
}

// ErrNothingKilled is what an orphans function wraps when it failed before
// killing anything, as when containerd is not up yet. Reconcile then keeps
// the flag, sets no hold and tries again on the next answer.
var ErrNothingKilled = errors.New("nothing killed")

// WithOrphans sets how Reconcile kills tenant containers whose pod UID is
// not in live and verifies they left the GPU. It returns an error unless
// verified. Without it Reconcile never clears the flag.
func WithOrphans(f func(ctx context.Context, live map[string]bool) error) Option {
	return func(m *Machine) { m.orphans = f }
}

// WithPhaseChange runs f with the new phase whenever it changes after Start,
// cooldown's end included. f runs under the machine's lock, so it must
// return at once and never call back into the machine.
func WithPhaseChange(f func(state.Phase)) Option {
	return func(m *Machine) { m.onPhase = f }
}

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

	cooldown time.Duration
	orphans  func(ctx context.Context, live map[string]bool) error
	// savedExchange is the LastExchange last written to disk.
	savedExchange time.Time
	// onPhase runs when the phase changes, lastPhase is the one it saw.
	onPhase   func(state.Phase)
	lastPhase state.Phase
}

// New loads the state at path. A missing file starts from an empty state. A
// corrupt one is renamed to path.corrupt and sets the UnknownState hold.
// Either way the result is saved, and the gate stays shut until Start. It
// errors only if the state cannot be saved.
func New(path string, g *gate.Gate, clock func() time.Time, opts ...Option) (*Machine, error) {
	m := &Machine{path: path, g: g, clock: clock, sessions: map[string]struct{}{}, cooldown: Cooldown}
	for _, o := range opts {
		o(m)
	}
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
		m.savedExchange = st.LastExchange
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
		m.savedExchange = m.st.LastExchange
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

// Sessions is the number of owner sessions open now.
func (m *Machine) Sessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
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

// SetAdmin sets or clears the Admin hold. It does nothing if the hold is
// already as asked, so a repeated answer writes nothing. Clearing it leaves
// every other hold. Setting it only shuts the gate, as a pause does; the
// caller reclaims.
func (m *Machine) SetAdmin(on bool, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, held := m.st.Holds[state.Admin]; held == on {
		return nil
	}
	next := m.cloneLocked()
	if on {
		setHold(&next, state.Admin, note, m.clock())
	} else {
		delete(next.Holds, state.Admin)
	}
	return m.commit(next)
}

// Exchanged records a report the server answered at t. It is written to
// disk at most once a minute on its own, and at once when t is before the
// value on disk; any other save carries it too.
func (m *Machine) Exchanged(t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.savedExchange.IsZero() && !t.Before(m.savedExchange) && t.Sub(m.savedExchange) < exchangeSaveEvery {
		m.st.LastExchange = t
		return nil
	}
	next := m.cloneLocked()
	next.LastExchange = t
	return m.commit(next)
}

// MarkIfSilent sets NeedsReconcile when no report has been answered for
// after, counted from LastExchange, or from start when there has been none.
// Kubernetes may have replaced the pods by then. It sets no hold and kills
// nothing: a control plane that is down never stops running work. It
// reports whether it set the flag.
func (m *Machine) MarkIfSilent(after time.Duration, start time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.NeedsReconcile {
		return false, nil
	}
	now := m.clock()
	if m.st.LastExchange.After(now) {
		// The clock went back, or the file was written with a wrong one.
		// Counting from the future would hold off detection until the clock
		// catches up, so count from now. The next save carries it.
		log.Printf("machine: last exchange %s is in the future, counting silence from now", m.st.LastExchange.Format(time.RFC3339))
		m.st.LastExchange = now
	}
	ref := m.st.LastExchange
	if ref.IsZero() {
		ref = start
	}
	if now.Sub(ref) < after {
		return false, nil
	}
	next := m.cloneLocked()
	next.NeedsReconcile = true
	return true, m.commit(next)
}

// Reconcile kills every tenant container whose pod UID is not in live,
// verifies they left the GPU, and then clears NeedsReconcile. Without the
// flag it does nothing. A nil live, or no WithOrphans, leaves the flag and
// kills nothing. So does a failure before anything was killed. A failed
// verification sets the VerifyFailed hold, which quarantines the machine,
// and leaves the flag.
func (m *Machine) Reconcile(ctx context.Context, live map[string]bool) error {
	m.mu.Lock()
	needed := m.st.NeedsReconcile
	orphans := m.orphans
	m.mu.Unlock()
	switch {
	case !needed:
		return nil
	case live == nil:
		return errors.New("no live pod list, still needs reconcile")
	case orphans == nil:
		return errors.New("cannot kill orphans, still needs reconcile")
	}
	if err := orphans(ctx, live); err != nil {
		if errors.Is(err, ErrNothingKilled) {
			return err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		next := m.cloneLocked()
		setHold(&next, state.VerifyFailed, "reconcile: "+err.Error(), m.clock())
		if serr := m.commit(next); serr != nil {
			return fmt.Errorf("%w, and %w", err, serr)
		}
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cloneLocked()
	next.NeedsReconcile = false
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
	next.CooldownUntil = m.clock().Add(m.cooldown)
}

func (m *Machine) cloneLocked() state.State {
	return state.State{
		Holds:          maps.Clone(m.st.Holds),
		CooldownUntil:  m.st.CooldownUntil,
		HostJobs:       slices.Clone(m.st.HostJobs),
		LastExchange:   m.st.LastExchange,
		NeedsReconcile: m.st.NeedsReconcile,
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
	m.savedExchange = next.LastExchange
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
	p := m.st.Phase(m.clock(), false)
	if m.started && p != m.lastPhase {
		m.lastPhase = p
		if m.onPhase != nil {
			m.onPhase(p)
		}
	}
	if m.started && !m.dirty && p == state.Lending {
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
