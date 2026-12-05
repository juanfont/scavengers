// Package runtime finds tenant containers through the CRI socket and stops
// them. KillCgroup is the fallback when the runtime is unreachable.
package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/juanfont/scavengers/internal/agent/proc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	labelNamespace = "io.kubernetes.pod.namespace"
	labelPod       = "io.kubernetes.pod.name"
	labelName      = "io.kubernetes.container.name"
)

// Container is a tenant container as the CRI reports it.
type Container struct {
	ID, Namespace, Pod, Name string
	Running                  bool
	// CgroupPath is the cgroup v2 path of the container, as seen from the
	// cgroup root. Empty if it could not be found.
	CgroupPath string
}

// Runtime is the container runtime as the agent uses it.
type Runtime interface {
	Tenants(ctx context.Context) ([]Container, error)
	Stop(ctx context.Context, id string) error
	State(ctx context.Context, id string) (running, gone bool, err error)
}

// CRI implements Runtime over a CRI socket.
type CRI struct {
	conn     *grpc.ClientConn
	rt       runtimeapi.RuntimeServiceClient
	procRoot string
	exempt   map[string]bool

	mu     sync.Mutex
	cached []Container
	paths  map[string]string // container ID to cgroup path
}

var _ Runtime = (*CRI)(nil)

// NewCRI connects lazily to the CRI socket. Containers in an exempt
// namespace, and containers without a pod namespace label, are not tenants.
// procRoot is used to find each container's cgroup.
func NewCRI(socket, procRoot string, exempt map[string]bool) (*CRI, error) {
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("runtime: connect %s: %w", socket, err)
	}
	return &CRI{
		conn:     conn,
		rt:       runtimeapi.NewRuntimeServiceClient(conn),
		procRoot: procRoot,
		exempt:   exempt,
		paths:    map[string]string{},
	}, nil
}

// Close releases the connection.
func (c *CRI) Close() error { return c.conn.Close() }

// Tenants lists running tenant containers. On success the result is kept for
// Cached.
func (c *CRI) Tenants(ctx context.Context) ([]Container, error) {
	resp, err := c.rt.ListContainers(ctx, &runtimeapi.ListContainersRequest{
		Filter: &runtimeapi.ContainerFilter{
			State: &runtimeapi.ContainerStateValue{State: runtimeapi.ContainerState_CONTAINER_RUNNING},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("runtime: list containers: %w", err)
	}

	var out []Container
	live := map[string]bool{}
	for _, ct := range resp.GetContainers() {
		ns, ok := ct.GetLabels()[labelNamespace]
		if !ok || c.exempt[ns] {
			continue
		}
		live[ct.GetId()] = true
		out = append(out, Container{
			ID:         ct.GetId(),
			Namespace:  ns,
			Pod:        ct.GetLabels()[labelPod],
			Name:       ct.GetLabels()[labelName],
			Running:    true,
			CgroupPath: c.cgroupPath(ctx, ct.GetId()),
		})
	}

	c.mu.Lock()
	c.cached = append([]Container(nil), out...)
	for id := range c.paths {
		if !live[id] {
			delete(c.paths, id)
		}
	}
	c.mu.Unlock()
	return out, nil
}

// Cached returns the last successful Tenants result, or nil before one.
func (c *CRI) Cached() []Container {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Container(nil), c.cached...)
}

// cgroupPath returns the cached path, or looks it up from the container's
// init pid. A failed lookup returns "" and is not cached.
func (c *CRI) cgroupPath(ctx context.Context, id string) string {
	c.mu.Lock()
	p, ok := c.paths[id]
	c.mu.Unlock()
	if ok {
		return p
	}

	resp, err := c.rt.ContainerStatus(ctx, &runtimeapi.ContainerStatusRequest{ContainerId: id, Verbose: true})
	if err != nil {
		return ""
	}
	var info struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal([]byte(resp.GetInfo()["info"]), &info); err != nil || info.Pid <= 0 {
		return ""
	}
	p, err = proc.CgroupPath(c.procRoot, info.Pid)
	if err != nil {
		return ""
	}
	c.mu.Lock()
	c.paths[id] = p
	c.mu.Unlock()
	return p
}

// Stop stops a container with no grace period. A container that is already
// gone is not an error.
func (c *CRI) Stop(ctx context.Context, id string) error {
	_, err := c.rt.StopContainer(ctx, &runtimeapi.StopContainerRequest{ContainerId: id, Timeout: 0})
	if status.Code(err) == codes.NotFound {
		return nil
	}
	if err != nil {
		return fmt.Errorf("runtime: stop %s: %w", id, err)
	}
	return nil
}

// State reports whether the container is running, or gone (unknown to the
// runtime, or exited).
func (c *CRI) State(ctx context.Context, id string) (running, gone bool, err error) {
	resp, err := c.rt.ContainerStatus(ctx, &runtimeapi.ContainerStatusRequest{ContainerId: id})
	if status.Code(err) == codes.NotFound {
		return false, true, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("runtime: status %s: %w", id, err)
	}
	switch resp.GetStatus().GetState() {
	case runtimeapi.ContainerState_CONTAINER_RUNNING:
		return true, false, nil
	case runtimeapi.ContainerState_CONTAINER_EXITED:
		return false, true, nil
	}
	return false, false, nil
}
