package main

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gpu"
)

// retryEvery is how often a failed NVML open is tried again.
const retryEvery = 10 * time.Second

// opener opens NVML: the GPU, the driver mismatch check and a close func.
type opener func() (gpu.GPU, func() (bool, error), func(), error)

// retryGPU is the GPU when NVML could not be opened. Every read fails, so
// the machine stays held as gpu-unreadable, and a read tries Open again at
// most every retryEvery. Once Open works it reads through, and the owner
// loop clears the hold.
type retryGPU struct {
	open  opener
	clock func() time.Time

	mu      sync.Mutex
	g       gpu.GPU
	check   func() (bool, error)
	closeFn func()
	lastTry time.Time
	lastErr error
}

// newRetryGPU starts from a failed first open, err, made just now.
func newRetryGPU(open opener, err error, clock func() time.Time) *retryGPU {
	return &retryGPU{open: open, clock: clock, lastTry: clock(), lastErr: err}
}

func (r *retryGPU) get() (gpu.GPU, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.g != nil {
		return r.g, nil
	}
	if now := r.clock(); now.Sub(r.lastTry) >= retryEvery {
		r.lastTry = now
		g, check, closeFn, err := r.open()
		if err == nil {
			log.Printf("nvml: opened")
			r.g, r.check, r.closeFn = g, check, closeFn
			return g, nil
		}
		if err.Error() != r.lastErr.Error() {
			log.Printf("nvml: %v", err)
		}
		r.lastErr = err
	}
	return nil, fmt.Errorf("gpu unreadable: %w", r.lastErr)
}

func (r *retryGPU) Devices() ([]gpu.Device, error) {
	g, err := r.get()
	if err != nil {
		return nil, err
	}
	return g.Devices()
}

func (r *retryGPU) Processes(uuid string) ([]gpu.Process, error) {
	g, err := r.get()
	if err != nil {
		return nil, err
	}
	return g.Processes(uuid)
}

// DriverCheck runs the driver mismatch check once NVML is open. Before
// that it errors, which leaves the driver-mismatch hold as it is.
func (r *retryGPU) DriverCheck() (bool, error) {
	r.mu.Lock()
	check := r.check
	r.mu.Unlock()
	if check == nil {
		return false, errors.New("nvml not open")
	}
	return check()
}

// Close closes NVML if it was opened.
func (r *retryGPU) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closeFn != nil {
		r.closeFn()
	}
}
