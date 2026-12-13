// Package runtime finds tenant containers through the CRI socket and stops
// them. KillCgroup is the fallback when the runtime is unreachable.
package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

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
	labelPodUID    = "io.kubernetes.pod.uid"
)

// Container is a tenant container as the CRI reports it.
type Container struct {
	ID, Namespace, Pod, Name string
	// PodUID is the pod's UID, from the CRI label or else the cgroup path.
	// Empty if neither has it.
	PodUID  string
	Running bool
	// CgroupPath is the cgroup v2 path of the container, as seen from the
	// cgroup root. Empty if it could not be found.
	CgroupPath string
}

// Runtime is the container runtime as the agent uses it.
type Runtime interface {
	// Tenants lists the running tenants. It drives killing.
	Tenants(ctx context.Context) ([]Container, error)
	// TenantIDs lists the IDs of tenants in any state, exited ones too.
	// It decides whose processes on the card are Scav's.
	TenantIDs(ctx context.Context) (map[string]bool, error)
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

// Info is containerd's CRI Status verbose info. Its "config" entry is the
// CRI plugin config as JSON.
func (c *CRI) Info(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := c.rt.Status(ctx, &runtimeapi.StatusRequest{Verbose: true})
	if err != nil {
		return nil, fmt.Errorf("runtime: status: %w", err)
	}
	return resp.GetInfo(), nil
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
		ns, ok := c.tenantNamespace(ct)
		if !ok {
			continue
		}
		live[ct.GetId()] = true
		path := c.cgroupPath(ctx, ct.GetId())
		uid := ct.GetLabels()[labelPodUID]
		if uid == "" {
			uid = PodUIDFromCgroup(path)
		}
		out = append(out, Container{
			ID:         ct.GetId(),
			Namespace:  ns,
			Pod:        ct.GetLabels()[labelPod],
			Name:       ct.GetLabels()[labelName],
			PodUID:     uid,
			Running:    true,
			CgroupPath: path,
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

// TenantIDs lists the IDs of tenant containers in any state, with the same
// exempt rule as Tenants.
func (c *CRI) TenantIDs(ctx context.Context) (map[string]bool, error) {
	resp, err := c.rt.ListContainers(ctx, &runtimeapi.ListContainersRequest{})
	if err != nil {
		return nil, fmt.Errorf("runtime: list containers: %w", err)
	}
	ids := map[string]bool{}
	for _, ct := range resp.GetContainers() {
		if _, ok := c.tenantNamespace(ct); ok {
			ids[ct.GetId()] = true
		}
	}
	return ids, nil
}

// tenantNamespace returns the pod namespace of a tenant container. A
// container without one, or in an exempt namespace, is not a tenant.
func (c *CRI) tenantNamespace(ct *runtimeapi.Container) (string, bool) {
	ns, ok := ct.GetLabels()[labelNamespace]
	if !ok || c.exempt[ns] {
		return "", false
	}
	return ns, true
}

// PodUIDFromCgroup finds the pod UID in a kubelet cgroup path, or returns
// "". The systemd driver names the pod's slice kubepods-<qos>-pod<uid>.slice
// with dashes in the UID turned into underscores, and cgroupfs names its
// directory pod<uid>.
func PodUIDFromCgroup(path string) string {
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		seg := strings.TrimSuffix(parts[i], ".slice")
		var uid string
		switch {
		case strings.HasPrefix(seg, "pod"):
			uid = seg[len("pod"):]
		case strings.HasPrefix(seg, "kubepods-"):
			_, after, ok := strings.Cut(seg, "-pod")
			if !ok {
				continue
			}
			uid = after
		default:
			continue
		}
		uid = strings.ReplaceAll(uid, "_", "-")
		if uid != "" && strings.Trim(uid, "0123456789abcdefABCDEF-") == "" {
			return uid
		}
	}
	return ""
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
