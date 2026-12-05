// Package fake is an in-memory GPU backend for tests and the integration harness.
package fake

import (
	"fmt"
	"sync"

	"github.com/juanfont/scavengers/internal/agent/gpu"
)

// Fake is a scriptable GPU backend. It is safe for concurrent use.
type Fake struct {
	mu      sync.Mutex
	devices []gpu.Device
	procs   map[string][]gpu.Process
	fail    error
}

var _ gpu.GPU = (*Fake)(nil)

// New returns a Fake with the given devices, in order.
func New(devices ...gpu.Device) *Fake {
	f := &Fake{
		devices: append([]gpu.Device(nil), devices...),
		procs:   make(map[string][]gpu.Process),
	}
	return f
}

// Add puts a process on a device.
func (f *Fake) Add(uuid string, p gpu.Process) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.procs[uuid] = append(f.procs[uuid], p)
}

// Remove drops every process with the given PID.
func (f *Fake) Remove(pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for uuid, ps := range f.procs {
		kept := ps[:0:0]
		for _, p := range ps {
			if p.PID != pid {
				kept = append(kept, p)
			}
		}
		f.procs[uuid] = kept
	}
}

// FailNext makes the next Devices or Processes call return err.
func (f *Fake) FailNext(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

func (f *Fake) takeFail() error {
	err := f.fail
	f.fail = nil
	return err
}

// Devices implements gpu.GPU.
func (f *Fake) Devices() ([]gpu.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.takeFail(); err != nil {
		return nil, err
	}
	return append([]gpu.Device(nil), f.devices...), nil
}

// Processes implements gpu.GPU. An unknown UUID is an error.
func (f *Fake) Processes(uuid string) ([]gpu.Process, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.takeFail(); err != nil {
		return nil, err
	}
	for _, d := range f.devices {
		if d.UUID == uuid {
			return append([]gpu.Process(nil), f.procs[uuid]...), nil
		}
	}
	return nil, fmt.Errorf("unknown gpu %q", uuid)
}

type mirror struct {
	uuid string
	pids func() []int
}

// Mirror returns a GPU with one device that reports every PID from pids as a
// compute process using 1 GiB.
func Mirror(uuid string, pids func() []int) gpu.GPU {
	return &mirror{uuid: uuid, pids: pids}
}

func (m *mirror) Devices() ([]gpu.Device, error) {
	return []gpu.Device{{UUID: m.uuid}}, nil
}

func (m *mirror) Processes(uuid string) ([]gpu.Process, error) {
	if uuid != m.uuid {
		return nil, fmt.Errorf("unknown gpu %q", uuid)
	}
	var out []gpu.Process
	for _, pid := range m.pids() {
		out = append(out, gpu.Process{PID: pid, UsedBytes: 1 << 30, Compute: true})
	}
	return out, nil
}
