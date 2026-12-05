// Package owner notices GPU jobs the owner started without telling Scav.
package owner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/machine"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// Poll returns the compute processes on every device that are outside any
// container. A pid that vanishes during lookup is skipped. Any other error
// is returned, so the caller fails closed.
func Poll(g gpu.GPU, containerOf func(int) (string, bool, error), startTime func(int) (uint64, error)) ([]state.HostJob, error) {
	devs, err := g.Devices()
	if err != nil {
		return nil, fmt.Errorf("list gpus: %w", err)
	}
	var jobs []state.HostJob
	seen := map[state.HostJob]struct{}{}
	for _, d := range devs {
		procs, err := g.Processes(d.UUID)
		if err != nil {
			return nil, fmt.Errorf("processes on %s: %w", d.UUID, err)
		}
		for _, p := range procs {
			if !p.Compute {
				continue
			}
			_, inContainer, err := containerOf(p.PID)
			if err != nil {
				if vanished(err) {
					continue
				}
				return nil, fmt.Errorf("container of pid %d: %w", p.PID, err)
			}
			if inContainer {
				continue
			}
			st, err := startTime(p.PID)
			if err != nil {
				if vanished(err) {
					continue
				}
				return nil, fmt.Errorf("start time of pid %d: %w", p.PID, err)
			}
			j := state.HostJob{PID: p.PID, StartTime: st}
			if _, dup := seen[j]; dup {
				continue
			}
			seen[j] = struct{}{}
			jobs = append(jobs, j)
		}
	}
	return jobs, nil
}

func vanished(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// Loop polls every interval until ctx is done. A poll error holds the machine
// as GPUUnreadable, and a good poll clears that hold, whoever set it. A host job not seen before
// sets the host jobs and calls reclaim once. Jobs ending set the host jobs
// without reclaim.
func Loop(ctx context.Context, interval time.Duration, poll func() ([]state.HostJob, error), m *machine.Machine, reclaim func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	unreadable, held := false, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		jobs, err := poll()
		if err != nil {
			if !unreadable {
				log.Printf("owner: gpu unreadable: %v", err)
			}
			// Write only on the transition, or again after a failed save.
			if !unreadable || !held {
				if err := m.SetHold(state.GPUUnreadable, err.Error()); err != nil {
					log.Printf("owner: hold gpu-unreadable: %v", err)
				} else {
					held = true
				}
			}
			unreadable = true
			continue
		}
		// Clear the hold whoever set it: this loop, the poll before it,
		// or an agent before a restart.
		if _, ok := m.Snapshot().Holds[state.GPUUnreadable]; unreadable || ok {
			if err := m.ClearHold(state.GPUUnreadable); err != nil {
				log.Printf("owner: clear gpu-unreadable: %v", err)
				continue
			}
			unreadable, held = false, false
			log.Printf("owner: gpu readable again")
		}
		cur := m.Snapshot().HostJobs
		switch {
		case hasNew(cur, jobs):
			if err := m.SetHostJobs(jobs); err != nil {
				log.Printf("owner: set host jobs: %v", err)
			}
			reclaim()
		case !sameSet(cur, jobs):
			if err := m.SetHostJobs(jobs); err != nil {
				log.Printf("owner: set host jobs: %v", err)
			}
		}
	}
}

func hasNew(cur, next []state.HostJob) bool {
	have := toSet(cur)
	for _, j := range next {
		if _, ok := have[j]; !ok {
			return true
		}
	}
	return false
}

func sameSet(a, b []state.HostJob) bool {
	return len(toSet(a)) == len(toSet(b)) && !hasNew(a, b)
}

func toSet(js []state.HostJob) map[state.HostJob]struct{} {
	s := make(map[state.HostJob]struct{}, len(js))
	for _, j := range js {
		s[j] = struct{}{}
	}
	return s
}
