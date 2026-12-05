// Package fake is an in-memory GPU backend for tests and the integration harness.
package fake

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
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
	uuid  string
	pids  func() []int
	extra func() ([]gpu.Process, error)
}

// Mirror returns a GPU with one device that reports every PID from pids as a
// compute process using 1 GiB.
func Mirror(uuid string, pids func() []int) gpu.GPU {
	return &mirror{uuid: uuid, pids: pids}
}

// MirrorWithExtra is Mirror plus the processes extra returns on every
// Processes call, for owner jobs in a harness. An extra error is returned.
func MirrorWithExtra(uuid string, pids func() []int, extra func() ([]gpu.Process, error)) gpu.GPU {
	return &mirror{uuid: uuid, pids: pids, extra: extra}
}

// ExtraFile returns a reader of extra processes from path, read on every
// call. Each line is "pid usedBytes compute", compute being true or false.
// Blank lines and lines starting with # are skipped. A missing file means no
// extra processes; a malformed one is an error.
func ExtraFile(path string) func() ([]gpu.Process, error) {
	return func() ([]gpu.Process, error) {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var out []gpu.Process
		sc := bufio.NewScanner(bytes.NewReader(b))
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, err := parseExtra(line)
			if err != nil {
				return nil, fmt.Errorf("%s line %d: %w", path, n, err)
			}
			out = append(out, p)
		}
		return out, sc.Err()
	}
}

func parseExtra(line string) (gpu.Process, error) {
	f := strings.Fields(line)
	if len(f) != 3 {
		return gpu.Process{}, fmt.Errorf("want 3 fields, got %d", len(f))
	}
	pid, err := strconv.Atoi(f[0])
	if err != nil {
		return gpu.Process{}, fmt.Errorf("pid: %w", err)
	}
	used, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil {
		return gpu.Process{}, fmt.Errorf("used bytes: %w", err)
	}
	compute, err := strconv.ParseBool(f[2])
	if err != nil {
		return gpu.Process{}, fmt.Errorf("compute: %w", err)
	}
	return gpu.Process{PID: pid, UsedBytes: used, Compute: compute}, nil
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
	if m.extra != nil {
		extra, err := m.extra()
		if err != nil {
			return nil, err
		}
		out = append(out, extra...)
	}
	return out, nil
}
