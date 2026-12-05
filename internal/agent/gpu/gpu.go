// Package gpu is the only view the agent has of GPUs.
package gpu

// Device is one GPU.
type Device struct {
	UUID          string
	Index         int
	DisplayActive bool
}

// Process is one process using a GPU.
type Process struct {
	PID       int
	StartTime uint64
	UsedBytes uint64
	Compute   bool
}

// GPU reads devices and the processes on them.
type GPU interface {
	Devices() ([]Device, error)
	Processes(uuid string) ([]Process, error)
}
