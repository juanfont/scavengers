package main

import (
	"errors"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
)

func TestRetryGPUReopensAtMostEvery10s(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { return now }
	opens := 0
	works := false
	closed := false
	dev := fake.New(gpu.Device{UUID: "GPU-0"})
	open := func() (gpu.GPU, func() (bool, error), func(), error) {
		opens++
		if !works {
			return nil, nil, nil, errors.New("nvml: driver not loaded")
		}
		return dev, func() (bool, error) { return true, nil }, func() { closed = true }, nil
	}
	// The first Open already failed in main.
	r := newRetryGPU(open, errors.New("nvml: driver not loaded"), clock)

	if _, err := r.Devices(); err == nil {
		t.Fatal("Devices before 10 s: want error")
	}
	if _, err := r.Processes("GPU-0"); err == nil {
		t.Fatal("Processes before 10 s: want error")
	}
	if _, err := r.DriverCheck(); err == nil {
		t.Fatal("DriverCheck while closed: want error")
	}
	if opens != 0 {
		t.Fatalf("opens within 10 s of the first try = %d, want 0", opens)
	}

	now = now.Add(10 * time.Second)
	if _, err := r.Devices(); err == nil {
		t.Fatal("Devices with NVML still failing: want error")
	}
	if opens != 1 {
		t.Fatalf("opens after 10 s = %d, want 1", opens)
	}
	r.Devices()
	r.Processes("GPU-0")
	if opens != 1 {
		t.Fatalf("opens within 10 s of the last try = %d, want 1", opens)
	}

	works = true
	now = now.Add(9 * time.Second)
	if _, err := r.Devices(); err == nil || opens != 1 {
		t.Fatalf("Devices 9 s after the last try: err %v, opens %d", err, opens)
	}
	now = now.Add(time.Second)
	devs, err := r.Devices()
	if err != nil || len(devs) != 1 || devs[0].UUID != "GPU-0" {
		t.Fatalf("Devices after NVML works = %v, %v", devs, err)
	}
	if _, err := r.Processes("GPU-0"); err != nil {
		t.Fatalf("Processes after open: %v", err)
	}
	if mismatch, err := r.DriverCheck(); err != nil || !mismatch {
		t.Fatalf("DriverCheck after open = %v, %v", mismatch, err)
	}
	now = now.Add(time.Hour)
	r.Devices()
	if opens != 2 {
		t.Fatalf("opens after success = %d, want 2", opens)
	}
	r.Close()
	if !closed {
		t.Fatal("Close did not close NVML")
	}
}
