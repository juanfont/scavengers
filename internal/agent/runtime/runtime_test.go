package runtime

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type fakeCRI struct {
	runtimeapi.UnimplementedRuntimeServiceServer

	mu         sync.Mutex
	containers map[string]*runtimeapi.Container
	pids       map[string]int
	stopped    []*runtimeapi.StopContainerRequest
}

func (f *fakeCRI) ListContainers(_ context.Context, r *runtimeapi.ListContainersRequest) (*runtimeapi.ListContainersResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*runtimeapi.Container
	for _, c := range f.containers {
		if st := r.GetFilter().GetState(); st != nil && st.GetState() != c.State {
			continue
		}
		out = append(out, c)
	}
	return &runtimeapi.ListContainersResponse{Containers: out}, nil
}

func (f *fakeCRI) StopContainer(_ context.Context, r *runtimeapi.StopContainerRequest) (*runtimeapi.StopContainerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, r)
	if r.ContainerId == "missing" {
		return nil, status.Error(codes.NotFound, "no such container")
	}
	return &runtimeapi.StopContainerResponse{}, nil
}

func (f *fakeCRI) ContainerStatus(_ context.Context, r *runtimeapi.ContainerStatusRequest) (*runtimeapi.ContainerStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.containers[r.ContainerId]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such container")
	}
	resp := &runtimeapi.ContainerStatusResponse{
		Status: &runtimeapi.ContainerStatus{Id: c.Id, State: c.State},
	}
	if r.Verbose {
		resp.Info = map[string]string{"info": fmt.Sprintf(`{"pid": %d, "sandboxID": "x"}`, f.pids[c.Id])}
	}
	return resp, nil
}

const (
	idA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func ctr(id, ns string, state runtimeapi.ContainerState) *runtimeapi.Container {
	return &runtimeapi.Container{
		Id:    id,
		State: state,
		Labels: map[string]string{
			labelNamespace: ns,
			labelPod:       "pod-" + id[:1],
			labelName:      "main",
		},
	}
}

// startFake serves f on a unix socket and returns the socket path and a stop func.
func startFake(t *testing.T, f *fakeCRI) (string, func()) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "cri.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	runtimeapi.RegisterRuntimeServiceServer(s, f)
	go func() { _ = s.Serve(l) }()
	stop := func() { s.Stop() }
	t.Cleanup(stop)
	return sock, stop
}

func newFake() *fakeCRI {
	return &fakeCRI{
		containers: map[string]*runtimeapi.Container{
			idA: ctr(idA, "kube-system", runtimeapi.ContainerState_CONTAINER_RUNNING),
			idB: ctr(idB, "team-a", runtimeapi.ContainerState_CONTAINER_RUNNING),
			idC: {Id: idC, State: runtimeapi.ContainerState_CONTAINER_RUNNING}, // no labels, not CRI
		},
		pids: map[string]int{idB: 4321},
	}
}

// procRootFor writes a /proc/4321/cgroup fixture and returns the root.
func procRootFor(t *testing.T, path string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "4321")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+path+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func newCRI(t *testing.T, f *fakeCRI) (*CRI, func()) {
	t.Helper()
	sock, stop := startFake(t, f)
	exempt := map[string]bool{"kube-system": true, "kube-public": true}
	c, err := NewCRI(sock, procRootFor(t, "/kubepods.slice/x.scope"), exempt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, stop
}

func TestTenantsFiltersExempt(t *testing.T) {
	c, _ := newCRI(t, newFake())
	got, err := c.Tenants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 tenant, got %+v", got)
	}
	want := Container{ID: idB, Namespace: "team-a", Pod: "pod-b", Name: "main", Running: true, CgroupPath: "/kubepods.slice/x.scope"}
	if got[0] != want {
		t.Errorf("got %+v, want %+v", got[0], want)
	}
}

func TestTenantIDsAnyState(t *testing.T) {
	const idD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	const idE = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	f := newFake()
	f.containers[idD] = ctr(idD, "team-a", runtimeapi.ContainerState_CONTAINER_EXITED)
	f.containers[idE] = ctr(idE, "kube-system", runtimeapi.ContainerState_CONTAINER_EXITED)
	c, _ := newCRI(t, f)
	ids, err := c.TenantIDs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || !ids[idB] || !ids[idD] {
		t.Fatalf("tenant ids = %v, want %s and %s", ids, idB[:4], idD[:4])
	}
	running, err := c.Tenants(context.Background())
	if err != nil || len(running) != 1 || running[0].ID != idB {
		t.Fatalf("running tenants = %+v, %v", running, err)
	}
}

func TestStopUsesZeroTimeout(t *testing.T) {
	f := newFake()
	c, _ := newCRI(t, f)
	if err := c.Stop(context.Background(), idB); err != nil {
		t.Fatal(err)
	}
	if len(f.stopped) != 1 || f.stopped[0].Timeout != 0 || f.stopped[0].ContainerId != idB {
		t.Fatalf("stop requests: %+v", f.stopped)
	}
}

func TestStopMissingIsNil(t *testing.T) {
	c, _ := newCRI(t, newFake())
	if err := c.Stop(context.Background(), "missing"); err != nil {
		t.Fatal(err)
	}
}

func TestCachedSurvivesOutage(t *testing.T) {
	c, stop := newCRI(t, newFake())
	if c.Cached() != nil {
		t.Fatal("Cached before any call should be nil")
	}
	if _, err := c.Tenants(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := c.Tenants(context.Background()); err == nil {
		t.Fatal("want error with the runtime down")
	}
	got := c.Cached()
	if len(got) != 1 || got[0].ID != idB || got[0].CgroupPath == "" {
		t.Fatalf("Cached after outage: %+v", got)
	}
}

func TestState(t *testing.T) {
	f := newFake()
	f.containers["dddd"] = ctr("dddd", "team-a", runtimeapi.ContainerState_CONTAINER_EXITED)
	f.containers["eeee"] = ctr("eeee", "team-a", runtimeapi.ContainerState_CONTAINER_CREATED)
	c, _ := newCRI(t, f)
	tests := []struct {
		id            string
		running, gone bool
	}{
		{idB, true, false},
		{"dddd", false, true},
		{"eeee", false, false},
		{"missing", false, true},
	}
	for _, tt := range tests {
		r, g, err := c.State(context.Background(), tt.id)
		if err != nil {
			t.Fatalf("%s: %v", tt.id, err)
		}
		if r != tt.running || g != tt.gone {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tt.id, r, g, tt.running, tt.gone)
		}
	}
}

func TestKillCgroupWritesOne(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "kubepods.slice", "x.scope")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "cgroup.kill")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := KillCgroup(root, "/kubepods.slice/x.scope"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if string(b) != "1" {
		t.Errorf("cgroup.kill = %q, want 1", b)
	}
}

func TestKillCgroupMissingIsNil(t *testing.T) {
	if err := KillCgroup(t.TempDir(), "/gone.scope"); err != nil {
		t.Fatalf("missing cgroup should be nil, got %v", err)
	}
}

func TestPodUIDFromCgroup(t *testing.T) {
	const uid = "0b3c8e2a-5f1d-4c6b-9a7e-2d4f6a8b0c1e"
	for _, tc := range []struct {
		name, path, want string
	}{
		{"systemd besteffort", "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod0b3c8e2a_5f1d_4c6b_9a7e_2d4f6a8b0c1e.slice/cri-containerd-" + idB + ".scope", uid},
		{"systemd burstable", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0b3c8e2a_5f1d_4c6b_9a7e_2d4f6a8b0c1e.slice/cri-containerd-" + idB + ".scope", uid},
		{"systemd guaranteed", "/kubepods.slice/kubepods-pod0b3c8e2a_5f1d_4c6b_9a7e_2d4f6a8b0c1e.slice/cri-containerd-" + idB + ".scope", uid},
		{"cgroupfs besteffort", "/kubepods/besteffort/pod0b3c8e2a-5f1d-4c6b-9a7e-2d4f6a8b0c1e/" + idB, uid},
		{"cgroupfs guaranteed", "/kubepods/pod0b3c8e2a-5f1d-4c6b-9a7e-2d4f6a8b0c1e/" + idB, uid},
		{"no pod", "/kubepods.slice/x.scope", ""},
		{"empty", "", ""},
		{"user slice", "/user.slice/user-1000.slice/session-2.scope", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PodUIDFromCgroup(tc.path); got != tc.want {
				t.Fatalf("PodUIDFromCgroup(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestTenantsPodUID(t *testing.T) {
	f := newFake()
	f.containers[idB].Labels[labelPodUID] = "uid-b"
	c, _ := newCRI(t, f)
	got, err := c.Tenants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PodUID != "uid-b" {
		t.Fatalf("tenants = %+v", got)
	}
}

func TestTenantsPodUIDFromCgroupWithoutLabel(t *testing.T) {
	f := newFake()
	sock, _ := startFake(t, f)
	root := procRootFor(t, "/kubepods/burstable/pod11111111-2222-3333-4444-555555555555/"+idB)
	c, err := NewCRI(sock, root, map[string]bool{"kube-system": true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	got, err := c.Tenants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PodUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("tenants = %+v", got)
	}
}
