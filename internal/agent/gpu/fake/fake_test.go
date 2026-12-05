package fake_test

import (
	"errors"
	"testing"

	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
)

func TestFakeAddRemove(t *testing.T) {
	f := fake.New(gpu.Device{UUID: "GPU-a", Index: 0}, gpu.Device{UUID: "GPU-b", Index: 1, DisplayActive: true})

	devs, err := f.Devices()
	if err != nil || len(devs) != 2 || devs[0].UUID != "GPU-a" || devs[1].UUID != "GPU-b" || !devs[1].DisplayActive {
		t.Fatalf("devices = %+v, %v", devs, err)
	}

	f.Add("GPU-a", gpu.Process{PID: 5, UsedBytes: 100, Compute: true})
	f.Add("GPU-a", gpu.Process{PID: 6, Compute: true})
	procs, err := f.Processes("GPU-a")
	if err != nil || len(procs) != 2 {
		t.Fatalf("procs = %+v, %v", procs, err)
	}

	f.Remove(5)
	procs, _ = f.Processes("GPU-a")
	if len(procs) != 1 || procs[0].PID != 6 {
		t.Fatalf("after remove = %+v", procs)
	}

	if _, err := f.Processes("GPU-nope"); err == nil {
		t.Fatal("unknown uuid should error")
	}
}

func TestFakeFailNext(t *testing.T) {
	f := fake.New(gpu.Device{UUID: "GPU-a"})
	boom := errors.New("boom")
	f.FailNext(boom)
	if _, err := f.Devices(); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Devices(); err != nil {
		t.Fatalf("second call: %v", err)
	}
	f.FailNext(boom)
	if _, err := f.Processes("GPU-a"); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Processes("GPU-a"); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

func TestMirror(t *testing.T) {
	pids := []int{10, 11}
	m := fake.Mirror("GPU-m", func() []int { return pids })

	devs, err := m.Devices()
	if err != nil || len(devs) != 1 || devs[0].UUID != "GPU-m" || devs[0].Index != 0 || devs[0].DisplayActive {
		t.Fatalf("devices = %+v, %v", devs, err)
	}
	procs, err := m.Processes("GPU-m")
	if err != nil || len(procs) != 2 {
		t.Fatalf("procs = %+v, %v", procs, err)
	}
	for i, p := range procs {
		if p.PID != pids[i] || !p.Compute || p.UsedBytes != 1<<30 || p.StartTime != 0 {
			t.Fatalf("proc %d = %+v", i, p)
		}
	}
	if _, err := m.Processes("other"); err == nil {
		t.Fatal("other uuid should error")
	}
}
