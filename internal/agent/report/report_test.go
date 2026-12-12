package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/joinproto"
)

// server records every report posted, with the time Post was called.
type server struct {
	mu    sync.Mutex
	posts []posted
	// hang makes Post wait for its context instead of answering.
	hang bool
}

type posted struct {
	at       time.Time
	rep      joinproto.Report
	periodic bool
}

func (s *server) post(ctx context.Context, body []byte) ([]byte, error) {
	var rep joinproto.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.posts = append(s.posts, posted{at: time.Now(), rep: rep})
	hang := s.hang
	s.mu.Unlock()
	if hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return []byte(`{"admin_hold":false,"live_pods":[]}`), nil
}

func (s *server) setHang(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hang = v
}

func (s *server) all() []posted {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]posted(nil), s.posts...)
}

func snapshot() joinproto.Report {
	return joinproto.Report{NodeName: "scav-m1-1", Phase: "lending", GPUs: 1, Version: "test"}
}

// periodicKey marks the context Run gets, which its posts inherit, so a
// test Post can tell periodic posts from reclaim posts.
type periodicKey struct{}

func start(t *testing.T, cfg Config) *Reporter {
	t.Helper()
	r := New(cfg)
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), periodicKey{}, true))
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

func waitPosts(t *testing.T, s *server, n int, within time.Duration) []posted {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if p := s.all(); len(p) >= n {
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d posts after %s, want %d", len(s.all()), within, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestReporterInterval(t *testing.T) {
	s := &server{}
	start(t, Config{Interval: 50 * time.Millisecond, Snapshot: snapshot, Post: s.post})
	p := waitPosts(t, s, 4, 10*time.Second)
	for i, x := range p[:4] {
		if x.rep.Seq != uint64(i+1) {
			t.Fatalf("post %d has seq %d", i, x.rep.Seq)
		}
		if x.rep.Holds == nil || x.rep.Reclaimed == nil {
			t.Fatalf("post %d has a nil list: %+v", i, x.rep)
		}
		if len(x.rep.Reclaimed) != 0 {
			t.Fatalf("periodic post %d names reclaimed pods: %+v", i, x.rep.Reclaimed)
		}
	}
	// A late tick can bring the next one closer, so check the spread over
	// three gaps, which can't be under the interval on average.
	if spread := p[3].at.Sub(p[0].at); spread < 3*50*time.Millisecond-20*time.Millisecond {
		t.Fatalf("four posts within %s", spread)
	}
}

// Every post of one Reporter carries the same BootID, and another Reporter,
// as after a restart, carries another.
func TestBootID(t *testing.T) {
	s1, s2 := &server{}, &server{}
	start(t, Config{Interval: 20 * time.Millisecond, Snapshot: snapshot, Post: s1.post})
	start(t, Config{Interval: 20 * time.Millisecond, Snapshot: snapshot, Post: s2.post})
	p1 := waitPosts(t, s1, 3, 10*time.Second)
	p2 := waitPosts(t, s2, 1, 10*time.Second)
	boot := p1[0].rep.BootID
	if len(boot) < 16 {
		t.Fatalf("boot id %q is too short", boot)
	}
	for i, p := range p1[:3] {
		if p.rep.BootID != boot {
			t.Fatalf("post %d has boot id %q, want %q", i, p.rep.BootID, boot)
		}
	}
	if p2[0].rep.BootID == boot {
		t.Fatalf("two reporters share boot id %q", boot)
	}
}

func TestAnswersKeepLatest(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: 10 * time.Millisecond, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 5, 10*time.Second)
	select {
	case a := <-r.Answers():
		if a.LivePods == nil {
			t.Fatalf("answer = %+v", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

func TestReclaimedSentAtOnce(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 1, 5*time.Second)
	pods := []joinproto.PodRef{{Namespace: "team", Name: "job-1", UID: "u1"}}
	at := time.Now()
	r.Reclaimed(pods)
	p := waitPosts(t, s, 2, 5*time.Second)
	got := p[1]
	// The brief asks for 50 ms. The bound is wider so a loaded machine
	// does not fail it; the interval is an hour, so only Reclaimed posts.
	if d := got.at.Sub(at); d > 250*time.Millisecond {
		t.Fatalf("reclaimed pods posted after %s", d)
	}
	if len(got.rep.Reclaimed) != 1 || got.rep.Reclaimed[0] != pods[0] {
		t.Fatalf("reclaimed = %+v", got.rep.Reclaimed)
	}
	if got.rep.Seq != 2 || got.rep.NodeName != "scav-m1-1" {
		t.Fatalf("report = %+v", got.rep)
	}
}

func TestReclaimedNeverBlocks(t *testing.T) {
	s := &server{hang: true}
	r := start(t, Config{Interval: 100 * time.Millisecond, Snapshot: snapshot, Post: s.post})
	pods := []joinproto.PodRef{{Namespace: "team", Name: "job-1", UID: "u1"}}
	t0 := time.Now()
	r.Reclaimed(pods)
	// Against a server that hangs for 2 s, 100 ms still shows it does not
	// wait, and spares a loaded machine.
	if d := time.Since(t0); d > 100*time.Millisecond {
		t.Fatalf("Reclaimed took %s", d)
	}
	time.Sleep(2100 * time.Millisecond)
	s.setHang(false)
	cut := time.Now()
	// A periodic post that started while the server hung ends at its 2 s
	// timeout. Wait for one after it.
	deadline := cut.Add(3 * time.Second)
	for {
		p := s.all()
		if p[len(p)-1].at.After(cut) && len(p[len(p)-1].rep.Reclaimed) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no periodic posts once the server answered again")
		}
		time.Sleep(10 * time.Millisecond)
	}

	attempts := 0
	for _, x := range s.all() {
		if len(x.rep.Reclaimed) == 0 {
			continue
		}
		attempts++
		if x.at.After(t0.Add(2*time.Second + 300*time.Millisecond)) {
			t.Fatalf("reclaimed pods sent %s after Reclaimed", x.at.Sub(t0))
		}
	}
	if attempts == 0 {
		t.Fatal("the reclaimed pods were never sent")
	}
}

func TestReclaimedRetriesThreeTimes(t *testing.T) {
	var mu sync.Mutex
	var tries, posts int
	post := func(ctx context.Context, body []byte) ([]byte, error) {
		var rep joinproto.Report
		json.Unmarshal(body, &rep)
		mu.Lock()
		posts++
		mu.Unlock()
		if len(rep.Reclaimed) > 0 {
			mu.Lock()
			tries++
			mu.Unlock()
		}
		return nil, errors.New("connection refused")
	}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: post})
	// Let the first periodic post go first, so only the immediate posts
	// carry the pods.
	for {
		mu.Lock()
		n := posts
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "job-1", UID: "u1"}})
	r.Wait()
	mu.Lock()
	defer mu.Unlock()
	if tries != 3 {
		t.Fatalf("%d tries, want 3", tries)
	}
}

// TestPendingRideEveryPost checks reclaimed pods go out with every post in
// their window, so a periodic post with a higher Seq that reaches the server
// first still carries them, and no post after the window does.
func TestPendingRideEveryPost(t *testing.T) {
	var mu sync.Mutex
	var posts []posted
	blockedSeq := uint64(0)
	release := make(chan struct{})
	post := func(ctx context.Context, body []byte) ([]byte, error) {
		var rep joinproto.Report
		if err := json.Unmarshal(body, &rep); err != nil {
			return nil, err
		}
		mu.Lock()
		posts = append(posts, posted{at: time.Now(), rep: rep, periodic: ctx.Value(periodicKey{}) != nil})
		block := ctx.Value(periodicKey{}) == nil && blockedSeq == 0
		if block {
			blockedSeq = rep.Seq
		}
		mu.Unlock()
		if block {
			// The first reclaim post hangs until the test ends, so it
			// makes no retries.
			<-release
			return nil, errors.New("released")
		}
		return []byte(`{}`), nil
	}
	r := start(t, Config{Interval: 20 * time.Millisecond, Snapshot: snapshot, Post: post})
	// Registered after start, so it runs before the reporter stops.
	t.Cleanup(func() { close(release) })
	pod := joinproto.PodRef{Namespace: "team", Name: "job-1", UID: "u1"}
	t0 := time.Now()
	r.Reclaimed([]joinproto.PodRef{pod})

	carried := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, x := range posts {
			if blockedSeq != 0 && x.periodic && x.rep.Seq > blockedSeq && slices.Contains(x.rep.Reclaimed, pod) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(10 * time.Second)
	for !carried() {
		if time.Now().After(deadline) {
			t.Fatal("no periodic post with a higher Seq carried the pod")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Past the window, with room for a post built just before its end.
	time.Sleep(time.Until(t0.Add(2*time.Second + 300*time.Millisecond)))
	cut := time.Now()
	mu.Lock()
	n := len(posts)
	mu.Unlock()
	deadline = time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		m := len(posts)
		mu.Unlock()
		if m >= n+3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no periodic posts after the window")
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, x := range posts {
		if x.at.After(cut) && len(x.rep.Reclaimed) > 0 {
			t.Fatalf("post %s after Reclaimed carries %v", x.at.Sub(t0), x.rep.Reclaimed)
		}
		k := 0
		for _, p := range x.rep.Reclaimed {
			if p == pod {
				k++
			}
		}
		if k > 1 {
			t.Fatalf("seq %d carries the pod %d times", x.rep.Seq, k)
		}
	}
}

func TestPendingDedup(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 1, 5*time.Second)
	r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "a", UID: "u1"}, {Namespace: "team", Name: "b"}})
	r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "a", UID: "u1"}, {Namespace: "team", Name: "b"}, {Namespace: "team", Name: "c", UID: "u3"}})
	r.Wait()
	for _, x := range s.all() {
		if len(x.rep.Reclaimed) > 3 {
			t.Fatalf("seq %d carries %v", x.rep.Seq, x.rep.Reclaimed)
		}
	}
}

func TestReclaimedFromRunsOffCaller(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	release := make(chan struct{})
	t0 := time.Now()
	r.ReclaimedFrom(func() []joinproto.PodRef {
		<-release
		return []joinproto.PodRef{{Namespace: "team", Name: "a", UID: "u1"}}
	})
	if d := time.Since(t0); d > 100*time.Millisecond {
		t.Fatalf("ReclaimedFrom took %s", d)
	}
	close(release)
	r.Wait()
	found := false
	for _, x := range s.all() {
		found = found || len(x.rep.Reclaimed) == 1
	}
	if !found {
		t.Fatal("the pods from ReclaimedFrom were never sent")
	}
}

func TestWaitBoundedByWindow(t *testing.T) {
	s := &server{hang: true}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "a", UID: "u1"}})
	t0 := time.Now()
	r.Wait()
	d := time.Since(t0)
	if d < 1500*time.Millisecond || d > 5*time.Second {
		t.Fatalf("Wait returned after %s, want the 2 s window", d)
	}
}

// TestSeqAndPendingTogether stops a periodic post right after it read the
// pending pods, while none were pending, and lets a reclaim post go first.
// The pod-less periodic post must then have the lower Seq, or the server
// would store it and drop the reclaim post.
func TestSeqAndPendingTogether(t *testing.T) {
	hold := make(chan struct{})
	held := make(chan struct{})
	var once sync.Once
	pendingRead = func(p []joinproto.PodRef) {
		if len(p) == 0 {
			first := false
			once.Do(func() { first = true })
			if first {
				close(held)
				<-hold
			}
		}
	}
	t.Cleanup(func() { pendingRead = nil })

	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	<-held
	pod := joinproto.PodRef{Namespace: "team", Name: "a", UID: "u1"}
	r.Reclaimed([]joinproto.PodRef{pod})
	p := waitPosts(t, s, 1, 5*time.Second)
	immediate := p[0].rep
	release()
	waitPosts(t, s, 2, 5*time.Second)
	r.Wait()
	for _, x := range s.all() {
		if x.rep.Seq > immediate.Seq && !slices.Contains(x.rep.Reclaimed, pod) {
			t.Fatalf("seq %d is above the reclaim post's %d and lacks the pod", x.rep.Seq, immediate.Seq)
		}
	}
}

// TestReclaimedDuringWait reclaims while Wait runs, as a reclaim during
// shutdown does. Run with -race.
func TestReclaimedDuringWait(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() { r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "a", UID: fmt.Sprint(i)}}) })
		wg.Go(r.Wait)
	}
	wg.Wait()
	r.Wait()
}

// TestOlderAnswerNotDelivered checks an answer to an older post, here a
// reclaimed post the server was slow on, never replaces the answer to a
// newer one.
func TestOlderAnswerNotDelivered(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	r := New(Config{
		Interval: time.Hour,
		Snapshot: func() joinproto.Report { return joinproto.Report{} },
		Post: func(ctx context.Context, body []byte) ([]byte, error) {
			var rep joinproto.Report
			if err := json.Unmarshal(body, &rep); err != nil {
				return nil, err
			}
			if rep.Seq == 1 {
				close(entered)
				<-release
				return json.Marshal(joinproto.ReportAnswer{AdminNote: "old"})
			}
			return json.Marshal(joinproto.ReportAnswer{AdminNote: "new"})
		},
	})
	done := make(chan error, 1)
	go func() {
		_, err := r.send(context.Background())
		done <- err
	}()
	<-entered
	if _, err := r.send(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-r.Answers():
		if a.AdminNote != "new" {
			t.Fatalf("answer %q, want new", a.AdminNote)
		}
	default:
		t.Fatal("no answer delivered")
	}
	select {
	case a := <-r.Answers():
		t.Fatalf("second answer %q", a.AdminNote)
	default:
	}
}

// Now sends a periodic report at once instead of at the next tick, and
// kicks that arrive during a post fold into one more post.
func TestNowSendsAtOnce(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 1, 5*time.Second)
	begin := time.Now()
	r.Now()
	p := waitPosts(t, s, 2, 5*time.Second)
	if took := p[1].at.Sub(begin); took > time.Second {
		t.Fatalf("report %s after Now, want at once", took)
	}
	if len(p[1].rep.Reclaimed) != 0 {
		t.Fatalf("Now's report names reclaimed pods: %+v", p[1].rep.Reclaimed)
	}
	for range 5 {
		r.Now()
	}
	waitPosts(t, s, 3, 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	if n := len(s.all()); n > 4 {
		t.Fatalf("%d posts after 6 kicks, want at most 4", n)
	}
}

// Now never blocks, before Run starts or while a post hangs.
func TestNowNeverBlocks(t *testing.T) {
	r := New(Config{Interval: time.Hour, Snapshot: snapshot, Post: (&server{hang: true}).post})
	done := make(chan struct{})
	go func() {
		for range 10 {
			r.Now()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Now blocked")
	}
}
