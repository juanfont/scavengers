// Package report sends the agent's state to the server, every interval and
// at once when a reclaim is about to kill borrowed pods.
//
// Nothing here is on the reclaim path. Reclaimed only starts a goroutine, and
// a server that is down or slow costs the reclaim nothing.
package report

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
)

const (
	// reclaimedWindow bounds how long reclaimed pods are tried. After it
	// they are dropped, so a late mark never lands after the pod's retry
	// was already counted.
	reclaimedWindow = 2 * time.Second
	// reclaimedAttempts is how many posts are tried within the window.
	reclaimedAttempts = 3
	// retryPause separates attempts that fail at once.
	retryPause = 100 * time.Millisecond
	// PostTimeout bounds each periodic post.
	PostTimeout = 2 * time.Second
)

// Config is what a Reporter needs.
type Config struct {
	// Interval is the time between periodic reports.
	Interval time.Duration
	// Snapshot returns the report to send, without Seq and Reclaimed.
	Snapshot func() joinproto.Report
	// Post sends a report body and returns the answer body. It must honour
	// ctx.
	Post func(ctx context.Context, body []byte) ([]byte, error)
}

// Reporter posts reports to the server.
type Reporter struct {
	cfg Config
	seq atomic.Uint64

	// answers holds the latest answer only. A newer one replaces an unread
	// one, so the reporter never blocks on a reader.
	answersMu sync.Mutex
	answers   chan joinproto.ReportAnswer

	// failing is true while periodic posts fail, so the error is logged
	// once per change.
	failing bool
}

// New returns a Reporter. Run starts the periodic reports.
func New(cfg Config) *Reporter {
	return &Reporter{cfg: cfg, answers: make(chan joinproto.ReportAnswer, 1)}
}

// Answers delivers the server's answers. Only the latest unread one is kept.
func (r *Reporter) Answers() <-chan joinproto.ReportAnswer { return r.answers }

// Run posts a report at once and then every interval, until ctx ends. Each
// post waits for the one before, so a hung server delays the next periodic
// report but nothing else.
func (r *Reporter) Run(ctx context.Context) error {
	t := time.NewTicker(r.cfg.Interval)
	defer t.Stop()
	for {
		pctx, cancel := context.WithTimeout(ctx, PostTimeout)
		_, err := r.send(pctx, nil)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil && !r.failing:
			log.Printf("report: %v, retrying every %s", err, r.cfg.Interval)
			r.failing = true
		case err == nil && r.failing:
			log.Printf("report: server answering again")
			r.failing = false
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Reclaimed reports pods a reclaim is about to kill. It returns at once and
// posts on its own goroutine, up to three times within 2 s, then drops them.
func (r *Reporter) Reclaimed(pods []joinproto.PodRef) {
	if len(pods) == 0 {
		return
	}
	pods = append([]joinproto.PodRef(nil), pods...)
	go r.sendReclaimed(pods)
}

func (r *Reporter) sendReclaimed(pods []joinproto.PodRef) {
	deadline := time.Now().Add(reclaimedWindow)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var err error
	for left := reclaimedAttempts; left > 0; left-- {
		// Split what is left of the window between the attempts left, so
		// a server that hangs still gets three tries.
		actx, acancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(left))
		_, err = r.send(actx, pods)
		acancel()
		if err == nil {
			return
		}
		if left > 1 {
			t := time.NewTimer(retryPause)
			select {
			case <-ctx.Done():
				t.Stop()
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	log.Printf("report: dropped %d reclaimed pods, the server did not take them within %s: %v", len(pods), reclaimedWindow, err)
}

// send posts one report with the next Seq.
func (r *Reporter) send(ctx context.Context, reclaimed []joinproto.PodRef) (joinproto.ReportAnswer, error) {
	rep := r.cfg.Snapshot()
	if rep.Holds == nil {
		rep.Holds = []string{}
	}
	rep.Reclaimed = reclaimed
	if rep.Reclaimed == nil {
		rep.Reclaimed = []joinproto.PodRef{}
	}
	rep.Seq = r.seq.Add(1)
	body, err := json.Marshal(rep)
	if err != nil {
		return joinproto.ReportAnswer{}, err
	}
	out, err := r.cfg.Post(ctx, body)
	if err != nil {
		return joinproto.ReportAnswer{}, err
	}
	var ans joinproto.ReportAnswer
	if err := json.Unmarshal(out, &ans); err != nil {
		return joinproto.ReportAnswer{}, err
	}
	r.deliver(ans)
	return ans, nil
}

// deliver puts ans on the channel, replacing an unread answer.
func (r *Reporter) deliver(ans joinproto.ReportAnswer) {
	r.answersMu.Lock()
	defer r.answersMu.Unlock()
	select {
	case <-r.answers:
	default:
	}
	r.answers <- ans
}
