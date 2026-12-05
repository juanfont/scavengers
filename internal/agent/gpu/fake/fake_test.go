package fake_test

import (
	"errors"
	"os"
	"path/filepath"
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

func TestMirrorWithExtra(t *testing.T) {
	extra := []gpu.Process{{PID: 9, UsedBytes: 5}}
	var extraErr error
	g := fake.MirrorWithExtra("GPU-m", func() []int { return []int{3} }, func() ([]gpu.Process, error) { return extra, extraErr })
	ps, err := g.Processes("GPU-m")
	if err != nil || len(ps) != 2 || ps[0].PID != 3 || !ps[0].Compute || ps[1] != extra[0] {
		t.Fatalf("processes = %+v, %v", ps, err)
	}
	extraErr = errors.New("bad extra")
	if _, err := g.Processes("GPU-m"); err == nil {
		t.Fatal("extra error not returned")
	}
}

func TestExtraFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "extra")
	read := fake.ExtraFile(path)

	ps, err := read()
	if err != nil || len(ps) != 0 {
		t.Fatalf("missing file: %+v, %v", ps, err)
	}

	if err := os.WriteFile(path, []byte("# owner job\n42 1073741824 true\n\n43 0 false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err = read()
	want := []gpu.Process{{PID: 42, UsedBytes: 1 << 30, Compute: true}, {PID: 43}}
	if err != nil || len(ps) != 2 || ps[0] != want[0] || ps[1] != want[1] {
		t.Fatalf("got %+v, %v", ps, err)
	}

	for _, bad := range []string{"42 1\n", "x 1 true\n", "42 y true\n", "42 1 maybe\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := read(); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}
