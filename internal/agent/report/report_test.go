package report

import (
	"context"
	"encoding/json"
	"errors"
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
	at  time.Time
	rep joinproto.Report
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

func start(t *testing.T, cfg Config) *Reporter {
	t.Helper()
	r := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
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
	p := waitPosts(t, s, 4, 2*time.Second)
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
		if i > 0 {
			if gap := x.at.Sub(p[i-1].at); gap < 40*time.Millisecond {
				t.Fatalf("posts %d and %d only %s apart", i-1, i, gap)
			}
		}
	}
}

func TestAnswersKeepLatest(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: 10 * time.Millisecond, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 5, 2*time.Second)
	select {
	case a := <-r.Answers():
		if a.LivePods == nil {
			t.Fatalf("answer = %+v", a)
		}
	case <-time.After(time.Second):
		t.Fatal("no answer")
	}
}

func TestReclaimedSentAtOnce(t *testing.T) {
	s := &server{}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: s.post})
	waitPosts(t, s, 1, time.Second)
	pods := []joinproto.PodRef{{Namespace: "team", Name: "job-1", UID: "u1"}}
	at := time.Now()
	r.Reclaimed(pods)
	p := waitPosts(t, s, 2, time.Second)
	got := p[1]
	if d := got.at.Sub(at); d > 50*time.Millisecond {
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
	if d := time.Since(t0); d > time.Millisecond {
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
		if x.at.After(t0.Add(2 * time.Second)) {
			t.Fatalf("reclaimed pods sent %s after Reclaimed", x.at.Sub(t0))
		}
	}
	if attempts == 0 || attempts > 3 {
		t.Fatalf("%d attempts to send the reclaimed pods", attempts)
	}
}

func TestReclaimedRetriesThreeTimes(t *testing.T) {
	var mu sync.Mutex
	var tries int
	post := func(ctx context.Context, body []byte) ([]byte, error) {
		var rep joinproto.Report
		json.Unmarshal(body, &rep)
		if len(rep.Reclaimed) > 0 {
			mu.Lock()
			tries++
			mu.Unlock()
		}
		return nil, errors.New("connection refused")
	}
	r := start(t, Config{Interval: time.Hour, Snapshot: snapshot, Post: post})
	r.Reclaimed([]joinproto.PodRef{{Namespace: "team", Name: "job-1", UID: "u1"}})
	time.Sleep(2500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if tries != 3 {
		t.Fatalf("%d tries, want 3", tries)
	}
}
