package nvml

import (
	"reflect"

	nv "github.com/NVIDIA/go-nvml/pkg/nvml"

	"github.com/juanfont/scavengers/internal/agent/gpu"
	"os"
	"testing"
)

func TestOpenWithoutDriver(t *testing.T) {
	for _, p := range []string{
		"/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1",
		"/usr/lib64/libnvidia-ml.so.1",
		"/usr/lib/libnvidia-ml.so.1",
	} {
		if _, err := os.Stat(p); err == nil {
			t.Skip("libnvidia-ml.so.1 present")
		}
	}
	g, closeFn, err := Open()
	if err == nil {
		closeFn()
		t.Fatalf("Open succeeded without a driver: %v", g)
	}
	if g != nil || closeFn != nil {
		t.Fatalf("Open returned values with an error")
	}
}

func TestMerge(t *testing.T) {
	got := merge(
		[]nv.ProcessInfo{{Pid: 1, UsedGpuMemory: 10}, {Pid: 2, UsedGpuMemory: 20}},
		[]nv.ProcessInfo{{Pid: 2, UsedGpuMemory: 21}, {Pid: 3, UsedGpuMemory: 30}},
	)
	want := []gpu.Process{
		{PID: 1, UsedBytes: 10, Compute: true},
		{PID: 2, UsedBytes: 20, Compute: true},
		{PID: 3, UsedBytes: 30},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}
