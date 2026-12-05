// Package nvml reads GPU devices and their processes through NVML.
package nvml

import (
	"fmt"
	"sync"

	nv "github.com/NVIDIA/go-nvml/pkg/nvml"

	"github.com/juanfont/scavengers/internal/agent/gpu"
)

type backend struct{}

// Open initialises NVML. The returned func shuts it down. It never panics.
func Open() (g gpu.GPU, closeFn func(), err error) {
	defer func() {
		if r := recover(); r != nil {
			g, closeFn, err = nil, nil, fmt.Errorf("NVML init panicked: %v", r)
		}
	}()
	if ret := nv.Init(); ret != nv.SUCCESS {
		return nil, nil, fmt.Errorf("NVML init: %s", nv.ErrorString(ret))
	}
	var once sync.Once
	return backend{}, func() { once.Do(func() { nv.Shutdown() }) }, nil
}

// DriverVersion returns the userspace driver version NVML reports.
// Only valid after a successful Open.
func DriverVersion() (string, error) {
	v, ret := nv.SystemGetDriverVersion()
	if ret != nv.SUCCESS {
		return "", fmt.Errorf("NVML driver version: %s", nv.ErrorString(ret))
	}
	return v, nil
}

func nvErr(what string, ret nv.Return) error {
	return fmt.Errorf("NVML %s: %s", what, nv.ErrorString(ret))
}

func (backend) Devices() ([]gpu.Device, error) {
	n, ret := nv.DeviceGetCount()
	if ret != nv.SUCCESS {
		return nil, nvErr("device count", ret)
	}
	out := make([]gpu.Device, 0, n)
	for i := 0; i < n; i++ {
		d, ret := nv.DeviceGetHandleByIndex(i)
		if ret != nv.SUCCESS {
			return nil, nvErr(fmt.Sprintf("device %d handle", i), ret)
		}
		uuid, ret := d.GetUUID()
		if ret != nv.SUCCESS {
			return nil, nvErr(fmt.Sprintf("device %d uuid", i), ret)
		}
		disp, ret := d.GetDisplayActive()
		if ret != nv.SUCCESS {
			return nil, nvErr(fmt.Sprintf("device %d display state", i), ret)
		}
		out = append(out, gpu.Device{UUID: uuid, Index: i, DisplayActive: disp == nv.FEATURE_ENABLED})
	}
	return out, nil
}

func (backend) Processes(uuid string) ([]gpu.Process, error) {
	d, ret := nv.DeviceGetHandleByUUID(uuid)
	if ret != nv.SUCCESS {
		return nil, nvErr("device "+uuid, ret)
	}
	compute, ret := d.GetComputeRunningProcesses()
	if ret != nv.SUCCESS {
		return nil, nvErr("compute processes", ret)
	}
	graphics, ret := d.GetGraphicsRunningProcesses()
	if err := graphicsErr(ret); err != nil {
		return nil, err
	}
	if ret != nv.SUCCESS {
		graphics = nil
	}
	return merge(compute, graphics), nil
}

// graphicsErr decides what a graphics query result means. NOT_SUPPORTED is
// normal on compute-only GPUs and means an empty list; any other failure is
// an error.
func graphicsErr(ret nv.Return) error {
	if ret == nv.SUCCESS || ret == nv.ERROR_NOT_SUPPORTED {
		return nil
	}
	return nvErr("graphics processes", ret)
}

// usedBytes maps NVML's VALUE_NOT_AVAILABLE sentinel to 0. The pid still
// counts as present.
func usedBytes(v uint64) uint64 {
	if v == ^uint64(0) { // nv.VALUE_NOT_AVAILABLE
		return 0
	}
	return v
}

// merge joins the two lists. A pid in both appears once with Compute set.
func merge(compute, graphics []nv.ProcessInfo) []gpu.Process {
	out := make([]gpu.Process, 0, len(compute)+len(graphics))
	idx := map[int]int{}
	for _, p := range compute {
		if _, ok := idx[int(p.Pid)]; ok {
			continue
		}
		idx[int(p.Pid)] = len(out)
		out = append(out, gpu.Process{PID: int(p.Pid), UsedBytes: usedBytes(p.UsedGpuMemory), Compute: true})
	}
	for _, p := range graphics {
		if _, ok := idx[int(p.Pid)]; ok {
			continue
		}
		idx[int(p.Pid)] = len(out)
		out = append(out, gpu.Process{PID: int(p.Pid), UsedBytes: usedBytes(p.UsedGpuMemory)})
	}
	return out
}
