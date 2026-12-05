//go:build !cgo

package main

import (
	"errors"

	"github.com/juanfont/scavengers/internal/agent/gpu"
)

// openNVML always fails: NVML needs cgo. The agent then holds the machine
// as gpu-unreadable, the same as any other NVML open failure.
func openNVML(string) (gpu.GPU, func() (bool, error), func(), error) {
	return nil, nil, nil, errors.New("scav was built without NVML")
}
