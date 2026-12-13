// Package state holds the agent's persisted holds and derives the machine
// phase from them.
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Reason names why a hold exists.
type Reason string

const (
	Owner            Reason = "owner"
	Pause            Reason = "pause"
	Admin            Reason = "admin"
	DriverMismatch   Reason = "driver-mismatch"
	UnhealthyGPU     Reason = "unhealthy-gpu"
	UnknownVersion   Reason = "unknown-version"
	UnreconciledWork Reason = "unreconciled-work"
	VerifyFailed     Reason = "verify-failed"
	GPUUnreadable    Reason = "gpu-unreadable"
	UnknownState     Reason = "unknown-state"
	PodFW            Reason = "podfw"
	PodNS            Reason = "podns"
	Hook             Reason = "hook"
	// Runtime is set while containerd runs runc or nvidia without the Scav
	// base spec, or can't say.
	Runtime Reason = "runtime"
)

// Hold records one reason the machine is not lent.
type Hold struct {
	Since time.Time
	Note  string
}

// HostJob identifies an owner process by PID and start time, so a reused PID
// is not mistaken for it.
type HostJob struct {
	PID       int
	StartTime uint64
}

// State is the agent's persisted state.
type State struct {
	Holds         map[Reason]Hold
	CooldownUntil time.Time
	HostJobs      []HostJob
	// LastExchange is the last report the server answered. Zero if none
	// has since the state was made.
	LastExchange time.Time
	// NeedsReconcile is set when the server has not answered for long
	// enough that Kubernetes may have replaced the pods here. It is not a
	// hold: nothing is killed and the phase does not change until an
	// answer lists the live pods.
	NeedsReconcile bool
}

// Phase is the machine phase derived from State.
type Phase string

const (
	Lending     Phase = "lending"
	Reclaiming  Phase = "reclaiming"
	OwnerHeld   Phase = "owner-held"
	Cooldown    Phase = "cooldown"
	Quarantined Phase = "quarantined"
)

// Phase derives the phase. Any hold other than Owner quarantines the machine,
// even next to an owner hold. An owner hold alone means OwnerHeld, unless a
// reclaim is still in progress. Cooldown applies only without holds.
func (s State) Phase(now time.Time, reclaiming bool) Phase {
	for r := range s.Holds {
		if r != Owner {
			return Quarantined
		}
	}
	if reclaiming {
		return Reclaiming
	}
	if len(s.Holds) > 0 {
		return OwnerHeld
	}
	if now.Before(s.CooldownUntil) {
		return Cooldown
	}
	return Lending
}

// Load reads the state file. A missing file returns an error satisfying
// errors.Is(err, os.ErrNotExist). A corrupt file returns a different error.
func Load(path string) (State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s *State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("corrupt state file %s: %w", path, err)
	}
	if s == nil {
		return State{}, fmt.Errorf("corrupt state file %s: null document", path)
	}
	return *s, nil
}

// Save writes the state to a temp file, fsyncs it, renames it over path and
// fsyncs the directory. On failure the previous file is left intact.
func Save(path string, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-*")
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
