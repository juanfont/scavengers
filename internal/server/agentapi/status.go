package agentapi

import (
	"sort"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

// Seen is the last report an incarnation sent.
type Seen struct {
	Report joinproto.Report
	// At is when the server received the report.
	At time.Time
	// Incarnation is as it was when the report was stored. It can be retired
	// since: check the store for its current state.
	Incarnation enrol.Incarnation
}

type entry struct {
	seen Seen
	// signedAt is the report's signing time, to tell a restart from a replay.
	signedAt time.Time
}

// Status holds the last report of each incarnation, in memory. A restart of
// the server starts it empty.
type Status struct {
	mu      sync.Mutex
	started time.Time
	last    map[string]entry
	changed chan struct{}
}

// NewStatus returns an empty Status that starts accepting reports now.
func NewStatus() *Status {
	return &Status{
		started: time.Now(),
		last:    map[string]entry{},
		changed: make(chan struct{}, 1),
	}
}

// Started is when this server process began accepting reports.
func (s *Status) Started() time.Time { return s.started }

// Get returns the last report of an incarnation.
func (s *Status) Get(incarnationID string) (Seen, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.last[incarnationID]
	return e.seen, ok
}

// All returns the last report of every incarnation, by node name.
func (s *Status) All() []Seen {
	s.mu.Lock()
	all := make([]Seen, 0, len(s.last))
	for _, e := range s.last {
		all = append(all, e.seen)
	}
	s.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].Incarnation.NodeName < all[j].Incarnation.NodeName })
	return all
}

// Changed signals after a report is stored. Signals coalesce: one pending
// signal stands for every report stored since the last receive.
func (s *Status) Changed() <-chan struct{} { return s.changed }

// put stores seen unless it is older than the stored report of the same
// incarnation, and returns the report the incarnation now has and whether seen
// was stored.
//
// A report signed before the stored one is dropped, whatever its BootID or
// Seq, so a replayed or delayed report from before an agent restart cannot
// roll the state back. Signing times are in whole seconds, so an equal time
// is let through to the rules below.
//
// A BootID other than the stored one is a restart and is stored. Within one
// BootID a Seq at or below the stored one is dropped, whenever it was signed.
//
// A report without a BootID follows Seq alone. Seq counts up from 1 per agent
// start: a Seq at or below the stored one is dropped, except that seq 1 above
// a stored Seq, or a lower Seq signed after the stored report, is a restart
// and is stored.
func (s *Status) put(seen Seen, signedAt time.Time) (Seen, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := seen.Incarnation.ID
	if old, ok := s.last[id]; ok {
		if signedAt.Before(old.signedAt) {
			return old.seen, false
		}
		seq, oldSeq := seen.Report.Seq, old.seen.Report.Seq
		boot := seen.Report.BootID
		restart := boot != "" && boot != old.seen.Report.BootID
		if boot == "" {
			// Seq 1 may be lost to a post that failed, so a later signing
			// time with a lower Seq is a restart too.
			restart = (seq == 1 && oldSeq > 1) || signedAt.After(old.signedAt)
		}
		if seq <= oldSeq && !restart {
			return old.seen, false
		}
	}
	s.last[id] = entry{seen: seen, signedAt: signedAt}
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return seen, true
}
