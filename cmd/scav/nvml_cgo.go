//go:build cgo

package main

import (
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/nvml"
)

// openNVML opens the NVML backend and the driver mismatch check that goes
// with it.
func openNVML(procRoot string) (gpu.GPU, func() (bool, error), func(), error) {
	g, closeFn, err := nvml.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	check := func() (bool, error) {
		v, err := nvml.DriverVersion()
		if err != nil {
			return false, err
		}
		return nvml.DriverMismatch(procRoot, v)
	}
	return g, check, closeFn, nil
}
