package join

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
)

const kubepodsDir = "sys/fs/cgroup/kubepods"

// kubepods makes the kubelet's cgroup under root, populated or not.
func kubepods(t *testing.T, root string, populated bool) {
	t.Helper()
	writeFile(t, filepath.Join(root, kubepodsDir, "cgroup.kill"), "")
	setPopulated(t, root, populated)
}

func setPopulated(t *testing.T, root string, populated bool) {
	t.Helper()
	v := "0"
	if populated {
		v = "1"
	}
	writeFile(t, filepath.Join(root, kubepodsDir, "cgroup.events"), "populated "+v+"\nfrozen 0\n")
}

func killed(t *testing.T, root string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, kubepodsDir, "cgroup.kill"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b) == "1"
}

// withoutCgroups drops the fake cgroup files, which leave writes to, from a
// snapshot.
func withoutCgroups(s map[string]string) map[string]string {
	for p := range s {
		if strings.HasPrefix(p, "/"+kubepodsDir) {
			delete(s, p)
		}
	}
	return s
}

// joined runs Join under a fresh root and returns the options for Leave.
func joined(t *testing.T) (string, *enrolServer, Options, *strings.Builder) {
	t.Helper()
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	var warn strings.Builder
	o.Stderr = &warn
	o.KillWait = 300 * time.Millisecond
	return root, srv, o, &warn
}

// Leave kills every pod's cgroup before it removes anything, and goes on once
// they are empty.
func TestLeaveKillsBorrowed(t *testing.T) {
	root, srv, o, warn := joined(t)
	kubepods(t, root, true)
	o.KillWait = 5 * time.Second
	// The kernel empties the cgroup once cgroup.kill is written.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for end := time.Now().Add(5 * time.Second); !killed(t, root); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				return
			}
		}
		setPopulated(t, root, false)
	}()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatalf("leave: %v", err)
	}
	<-done
	if len(srv.leaves) != 1 {
		t.Errorf("server told %d times", len(srv.leaves))
	}
	if _, err := os.Lstat(filepath.Join(root, StatePath)); !os.IsNotExist(err) {
		t.Errorf("join.json still there: %v", err)
	}
	if !strings.Contains(warn.String(), "killed the borrowed containers") {
		t.Errorf("leave did not say it killed them: %q", warn.String())
	}
	if !strings.Contains(warn.String(), "GPU not checked") {
		t.Errorf("leave did not say the GPU went unchecked: %q", warn.String())
	}
}

// A borrowed process that outlives cgroup.kill keeps everything in place: the
// server is not told and nothing is removed.
func TestLeaveRefusesWhileBorrowedRun(t *testing.T) {
	root, srv, o, _ := joined(t)
	kubepods(t, root, true)
	before := withoutCgroups(snapshot(t, root))
	_, err := Leave(context.Background(), o)
	if !errors.Is(err, ErrBorrowedRunning) || !strings.HasPrefix(err.Error(), "borrowed containers still running, ") {
		t.Fatalf("leave: %v, want borrowed containers still running", err)
	}
	if !killed(t, root) {
		t.Error("cgroup.kill not written")
	}
	if len(srv.leaves) != 0 {
		t.Error("server told while borrowed containers run")
	}
	diffSnapshots(t, before, withoutCgroups(snapshot(t, root)))
}

// An unreadable cgroup is doubt, and doubt refuses.
func TestLeaveRefusesUnreadableCgroup(t *testing.T) {
	root, srv, o, _ := joined(t)
	writeFile(t, filepath.Join(root, kubepodsDir, "cgroup.kill"), "")
	before := withoutCgroups(snapshot(t, root))
	if _, err := Leave(context.Background(), o); !errors.Is(err, ErrBorrowedRunning) {
		t.Fatalf("leave with no cgroup.events: %v", err)
	}
	if len(srv.leaves) != 0 {
		t.Error("server told")
	}
	diffSnapshots(t, before, withoutCgroups(snapshot(t, root)))
}

// The systemd driver's kubepods.slice is killed as well.
func TestLeaveKillsKubepodsSlice(t *testing.T) {
	root, _, o, _ := joined(t)
	slice := filepath.Join(root, "sys/fs/cgroup/kubepods.slice")
	writeFile(t, filepath.Join(slice, "cgroup.kill"), "")
	writeFile(t, filepath.Join(slice, "cgroup.events"), "populated 1\n")
	if _, err := Leave(context.Background(), o); !errors.Is(err, ErrBorrowedRunning) || !strings.Contains(err.Error(), "kubepods.slice") {
		t.Fatalf("leave: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(slice, "cgroup.kill")); string(b) != "1" {
		t.Error("kubepods.slice/cgroup.kill not written")
	}
}

func onCard(t *testing.T, root string, pid int, cgroup string) {
	t.Helper()
	if cgroup != "" {
		writeFile(t, filepath.Join(root, "proc", strconv.Itoa(pid), "cgroup"), "0::"+cgroup+"\n")
	}
}

// A borrowed process still on the GPU refuses leave, even with the cgroups
// empty. The owner's own processes on the card, and processes gone by the time
// leave looks, do not.
func TestLeaveChecksGPU(t *testing.T) {
	dev := gpu.Device{UUID: "GPU-1"}
	for name, tc := range map[string]struct {
		cgroups map[int]string
		fail    error
		refuse  bool
	}{
		"owner's process":    {cgroups: map[int]string{100: "/user.slice/user-1000.slice/session-1.scope"}},
		"process gone":       {cgroups: map[int]string{101: ""}},
		"borrowed process":   {cgroups: map[int]string{102: "/kubepods/besteffort/pod1/abc"}, refuse: true},
		"systemd driver":     {cgroups: map[int]string{103: "/kubepods.slice/kubepods-besteffort.slice/x.scope"}, refuse: true},
		"unreadable backend": {fail: errors.New("nvml: GPU is lost"), refuse: true},
	} {
		t.Run(name, func(t *testing.T) {
			root, srv, o, warn := joined(t)
			kubepods(t, root, false)
			g := fake.New(dev)
			for pid, cg := range tc.cgroups {
				g.Add(dev.UUID, gpu.Process{PID: pid, Compute: true})
				onCard(t, root, pid, cg)
			}
			if tc.fail != nil {
				g.FailNext(tc.fail)
			}
			o.GPU = g
			_, err := Leave(context.Background(), o)
			if tc.refuse {
				if !errors.Is(err, ErrBorrowedRunning) {
					t.Fatalf("leave: %v, want borrowed containers still running", err)
				}
				if len(srv.leaves) != 0 {
					t.Error("server told")
				}
				if _, err := os.Lstat(filepath.Join(root, StatePath)); err != nil {
					t.Errorf("join.json removed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("leave: %v", err)
			}
			if strings.Contains(warn.String(), "GPU not checked") {
				t.Errorf("said the GPU was not checked: %q", warn.String())
			}
		})
	}
}

// Without install.json leave still kills the borrowed containers first.
func TestRecoverStateKillsBorrowed(t *testing.T) {
	root, srv, o, _ := joined(t)
	if err := os.Remove(filepath.Join(root, ManifestPath)); err != nil {
		t.Fatal(err)
	}
	kubepods(t, root, true)
	if _, err := Leave(context.Background(), o); !errors.Is(err, ErrBorrowedRunning) {
		t.Fatalf("leave: %v", err)
	}
	if len(srv.leaves) != 0 {
		t.Error("server told")
	}
	if _, err := os.Lstat(filepath.Join(root, StatePath)); err != nil {
		t.Errorf("join.json removed: %v", err)
	}
}
