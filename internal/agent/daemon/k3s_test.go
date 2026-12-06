package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// logLines collects what a supervisor logs.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(line string) bool { return strings.Contains(line, s) })
}

// script writes an executable shell script and returns its path.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k3s")
	must(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return p
}

// starts reads the start times a script appended to file.
func starts(t *testing.T, file string) []time.Time {
	t.Helper()
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil
	}
	must(t, err)
	var out []time.Time
	for _, l := range strings.Fields(string(b)) {
		var ns int64
		fmt.Sscan(l, &ns)
		out = append(out, time.Unix(0, ns))
	}
	return out
}

func runSupervisor(t *testing.T, s *supervisor) (stop func() time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.run(ctx)
	}()
	return func() time.Duration {
		start := time.Now()
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not stop")
		}
		return time.Since(start)
	}
}

// TestK3sSupervisorRestarts checks a child that exits is started again, with
// waits doubling up to the cap, its output logged with a prefix, and that
// the supervisor stops when ctx ends.
func TestK3sSupervisorRestarts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "starts")
	bin := script(t, `date +%s%N >> `+file+`
echo "hello from k3s $1 $2 $3"
exit 1`)
	var logs logLines
	s := &supervisor{
		cmd:        func(ctx context.Context) *exec.Cmd { return exec.Command(bin, "agent", "--config", "/x.yaml") },
		min:        50 * time.Millisecond,
		max:        200 * time.Millisecond,
		resetAfter: time.Minute,
		grace:      time.Second,
		logf:       logs.logf,
	}
	stop := runSupervisor(t, s)
	deadline := time.Now().Add(10 * time.Second)
	for len(starts(t, file)) < 6 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	got := starts(t, file)
	if len(got) < 6 {
		t.Fatalf("%d starts, want at least 6", len(got))
	}
	// Waits: 50, 100, 200, 200, 200 ms. Allow slack for the shell starting.
	want := []time.Duration{50, 100, 200, 200, 200}
	for i, w := range want {
		gap := got[i+1].Sub(got[i])
		w *= time.Millisecond
		if gap < w || gap > w+400*time.Millisecond {
			t.Errorf("gap %d is %s, want about %s", i, gap, w)
		}
	}
	n := len(starts(t, file))
	time.Sleep(400 * time.Millisecond)
	if m := len(starts(t, file)); m != n {
		t.Errorf("started %d more times after stop", m-n)
	}
	if !logs.has("k3s: hello from k3s agent --config /x.yaml") {
		t.Errorf("child output not logged with k3s: prefix: %q", logs.lines)
	}
}

// TestK3sSupervisorResetsBackoff checks a child that stayed up past
// resetAfter is restarted after the shortest wait again.
func TestK3sSupervisorResetsBackoff(t *testing.T) {
	file := filepath.Join(t.TempDir(), "starts")
	count := filepath.Join(t.TempDir(), "count")
	// Runs 3 quick exits, then one long run, then quick exits again.
	bin := script(t, `date +%s%N >> `+file+`
n=$(cat `+count+` 2>/dev/null || echo 0); n=$((n+1)); echo $n > `+count+`
if [ $n -eq 4 ]; then sleep 0.5; fi
exit 1`)
	s := &supervisor{
		cmd:        func(ctx context.Context) *exec.Cmd { return exec.Command(bin) },
		min:        50 * time.Millisecond,
		max:        800 * time.Millisecond,
		resetAfter: 300 * time.Millisecond,
		grace:      time.Second,
		logf:       func(string, ...any) {},
	}
	stop := runSupervisor(t, s)
	deadline := time.Now().Add(10 * time.Second)
	for len(starts(t, file)) < 5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	got := starts(t, file)
	if len(got) < 5 {
		t.Fatalf("%d starts, want 5", len(got))
	}
	// Start 4 ran 500 ms, so start 5 follows its exit after 50 ms, not 400.
	if gap := got[4].Sub(got[3]); gap > 500*time.Millisecond+300*time.Millisecond {
		t.Errorf("gap after a long run %s, want about 550ms", gap)
	}
}

// TestK3sSupervisorStops checks shutdown sends SIGTERM, and SIGKILL after
// the grace period to a child that ignores it.
func TestK3sSupervisorStops(t *testing.T) {
	t.Run("term", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "events")
		bin := script(t, `trap 'echo term >> `+file+`; exit 0' TERM
echo up >> `+file+`
while :; do sleep 0.05; done`)
		s := &supervisor{
			cmd: func(ctx context.Context) *exec.Cmd { return exec.Command(bin) },
			min: time.Second, max: time.Second, resetAfter: time.Minute, grace: 5 * time.Second,
			logf: func(string, ...any) {},
		}
		stop := runSupervisor(t, s)
		waitFile(t, file, "up")
		if d := stop(); d > 2*time.Second {
			t.Errorf("stop took %s", d)
		}
		waitFile(t, file, "term")
	})
	t.Run("kill", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "events")
		bin := script(t, `trap '' TERM
echo up >> `+file+`
while :; do sleep 0.05; done`)
		s := &supervisor{
			cmd: func(ctx context.Context) *exec.Cmd { return exec.Command(bin) },
			min: time.Second, max: time.Second, resetAfter: time.Minute, grace: 300 * time.Millisecond,
			logf: func(string, ...any) {},
		}
		stop := runSupervisor(t, s)
		waitFile(t, file, "up")
		if d := stop(); d < 300*time.Millisecond || d > 3*time.Second {
			t.Errorf("stop took %s, want about the 300ms grace", d)
		}
	})
}

func waitFile(t *testing.T, file, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(file)
		if strings.Contains(string(b), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never got %q: %q", file, want, b)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestK3sSupervisorNoStartAfterShutdown checks no child starts once
// shutdown has begun.
func TestK3sSupervisorNoStartAfterShutdown(t *testing.T) {
	bin := script(t, `exit 0`)
	var made int
	s := &supervisor{
		cmd: func(ctx context.Context) *exec.Cmd {
			made++
			return exec.Command(bin)
		},
		min: time.Second, max: time.Second, resetAfter: time.Minute, grace: time.Second,
		logf: func(string, ...any) {},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.run(ctx)
	if made != 0 {
		t.Fatalf("made %d commands after shutdown", made)
	}
}
