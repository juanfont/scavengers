// Package report sends the agent's state to the server, every interval and
// at once when a reclaim is about to kill borrowed pods.
//
// Nothing here is on the reclaim path. Reclaimed only starts a goroutine, and
// a server that is down or slow costs the reclaim nothing. Reclaimed pods
// ride every post for 2 s, since the server drops a post whose Seq is not
// above the last one it stored, and a periodic post may overtake them.
package report

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log"
	"sort"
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

// pendingRead, when set, is called by every send once it has read the
// pending pods and taken its Seq. For tests.
var pendingRead func(pending []joinproto.PodRef)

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
	// bootID is random per Reporter, so per agent start. The server takes a
	// new one as a restart and otherwise drops a post whose Seq is not above
	// the last it stored.
	bootID string

	// pending holds reclaimed pods until their window ends. Every post made
	// in the window carries them, periodic ones too, so the server gets
	// them even when it drops a post by its Seq.
	pendingMu sync.Mutex
	pending   map[string]pendingPod

	// sends tracks the goroutines Reclaimed starts until Wait is called.
	// After that a send still runs, bounded by its window, but untracked,
	// so no Add races Wait.
	sendsMu  sync.Mutex
	stopping bool
	sends    sync.WaitGroup

	// answers holds the latest answer only. A newer one replaces an unread
	// one, so the reporter never blocks on a reader.
	answersMu sync.Mutex
	answers   chan joinproto.ReportAnswer
	// kick holds one pending Now.
	kick chan struct{}
	// answeredSeq is the Seq of the post whose answer was last delivered.
	// An answer to an older post is dropped, so a slow post never
	// overwrites what the server said later.
	answeredSeq uint64

	// failing is true while periodic posts fail, so the error is logged
	// once per change.
	failing bool
}

type pendingPod struct {
	pod   joinproto.PodRef
	until time.Time
}

// New returns a Reporter. Run starts the periodic reports.
func New(cfg Config) *Reporter {
	return &Reporter{
		cfg:     cfg,
		bootID:  rand.Text(),
		pending: map[string]pendingPod{},
		answers: make(chan joinproto.ReportAnswer, 1),
		kick:    make(chan struct{}, 1),
	}
}

// Answers delivers the server's answers. Only the latest unread one is kept.
func (r *Reporter) Answers() <-chan joinproto.ReportAnswer { return r.answers }

// Now asks Run for a report at once, as after a phase change, so the
// server's quota and taints follow within a round trip and not the next
// tick. It never blocks. Calls during a post fold into one more post.
func (r *Reporter) Now() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Run posts a report at once and then every interval, or at once after Now,
// until ctx ends. Each post waits for the one before, so a hung server
// delays the next periodic report but nothing else.
func (r *Reporter) Run(ctx context.Context) error {
	t := time.NewTicker(r.cfg.Interval)
	defer t.Stop()
	for {
		pctx, cancel := context.WithTimeout(ctx, PostTimeout)
		_, err := r.send(pctx)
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
		case <-r.kick:
			t.Reset(r.cfg.Interval)
		}
	}
}

// Wait waits for the posts Reclaimed started. Each ends within its 2 s
// window when Post honours its context. Posts started after Wait is called
// still run, and are not waited for.
func (r *Reporter) Wait() {
	r.sendsMu.Lock()
	r.stopping = true
	r.sendsMu.Unlock()
	r.sends.Wait()
}

// Reclaimed reports pods a reclaim is about to kill. It returns at once and
// posts on its own goroutine, up to three times within 2 s. Every other post
// in those 2 s carries the pods too. Then they are dropped.
func (r *Reporter) Reclaimed(pods []joinproto.PodRef) {
	pods = append([]joinproto.PodRef(nil), pods...)
	r.ReclaimedFrom(func() []joinproto.PodRef { return pods })
}

// ReclaimedFrom is Reclaimed with the pods worked out by pods, which runs
// on the new goroutine and not the caller's.
func (r *Reporter) ReclaimedFrom(pods func() []joinproto.PodRef) {
	run := func() {
		if ps := pods(); len(ps) > 0 {
			r.sendReclaimed(ps)
		}
	}
	r.sendsMu.Lock()
	defer r.sendsMu.Unlock()
	if r.stopping {
		go run()
		return
	}
	r.sends.Go(run)
}

// key names a pod by its UID, or by namespace and name without one.
func key(p joinproto.PodRef) string {
	if p.UID != "" {
		return "uid/" + p.UID
	}
	return "name/" + p.Namespace + "/" + p.Name
}

func (r *Reporter) sendReclaimed(pods []joinproto.PodRef) {
	deadline := time.Now().Add(reclaimedWindow)
	r.pendingMu.Lock()
	for _, p := range pods {
		r.pending[key(p)] = pendingPod{pod: p, until: deadline}
	}
	r.pendingMu.Unlock()

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var err error
	for left := reclaimedAttempts; left > 0; left-- {
		// Split what is left of the window between the attempts left, so
		// a server that hangs still gets three tries.
		actx, acancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(left))
		_, err = r.send(actx)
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
	log.Printf("report: %d reclaimed pods not taken within %s, dropped once their window ends: %v", len(pods), reclaimedWindow, err)
}

// current returns the pending pods whose window has not ended, removing the
// rest, the earliest end among them, and the next Seq. The Seq is taken
// under the same lock as the read, so a post with a higher Seq carries
// every pod registered before it.
func (r *Reporter) current() ([]joinproto.PodRef, time.Time, uint64) {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	seq := r.seq.Add(1)
	now := time.Now()
	out := []joinproto.PodRef{}
	var first time.Time
	for k, p := range r.pending {
		if !now.Before(p.until) {
			delete(r.pending, k)
			continue
		}
		out = append(out, p.pod)
		if first.IsZero() || p.until.Before(first) {
			first = p.until
		}
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out, first, seq
}

// send posts one report with the next Seq and the pending pods. A post that
// carries pods ends with the earliest of their windows, so none lands late.
func (r *Reporter) send(ctx context.Context) (joinproto.ReportAnswer, error) {
	rep := r.cfg.Snapshot()
	if rep.Holds == nil {
		rep.Holds = []string{}
	}
	var until time.Time
	rep.Reclaimed, until, rep.Seq = r.current()
	rep.BootID = r.bootID
	if pendingRead != nil {
		pendingRead(rep.Reclaimed)
	}
	if !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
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
	r.deliver(ans, rep.Seq)
	return ans, nil
}

// deliver puts ans, the answer to the post with seq, on the channel,
// replacing an unread answer. It drops ans if an answer to a later post was
// already delivered.
func (r *Reporter) deliver(ans joinproto.ReportAnswer, seq uint64) {
	r.answersMu.Lock()
	defer r.answersMu.Unlock()
	if seq <= r.answeredSeq {
		return
	}
	r.answeredSeq = seq
	select {
	case <-r.answers:
	default:
	}
	r.answers <- ans
}
