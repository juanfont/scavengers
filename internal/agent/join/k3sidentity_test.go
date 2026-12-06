package join

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestK3sIdentityFiles(t *testing.T) {
	want := []string{
		"/var/lib/rancher/k3s/agent/client-ca.crt",
		"/var/lib/rancher/k3s/agent/server-ca.crt",
		"/var/lib/rancher/k3s/agent/client-kubelet.crt",
		"/var/lib/rancher/k3s/agent/client-kubelet.key",
		"/var/lib/rancher/k3s/agent/serving-kubelet.crt",
		"/var/lib/rancher/k3s/agent/serving-kubelet.key",
		"/var/lib/rancher/k3s/agent/client-kube-proxy.crt",
		"/var/lib/rancher/k3s/agent/client-kube-proxy.key",
		"/var/lib/rancher/k3s/agent/client-k3s-controller.crt",
		"/var/lib/rancher/k3s/agent/client-k3s-controller.key",
		"/var/lib/rancher/k3s/agent/kubelet.kubeconfig",
		"/var/lib/rancher/k3s/agent/kubeproxy.kubeconfig",
		"/var/lib/rancher/k3s/agent/k3scontroller.kubeconfig",
		"/etc/rancher/node/password",
	}
	if !slices.Equal(K3sIdentity, want) {
		t.Fatalf("K3sIdentity = %q, want %q", K3sIdentity, want)
	}
}

// k3sMachine puts a joined k3s agent's identity, some of k3s's other data
// and the cni0 bridge under root. It returns the other data's paths.
func k3sMachine(t *testing.T, root string) []string {
	t.Helper()
	for _, p := range K3sIdentity {
		writeFile(t, filepath.Join(root, p), "secret "+p)
	}
	others := []string{
		"/var/lib/rancher/k3s/agent/images/k3s-airgap.tar",
		"/var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content/blob",
		"/var/lib/rancher/k3s/agent/etc/k3s-agent-load-balancer.json",
		"/var/lib/rancher/k3s/data/cni/bridge",
		"/etc/rancher/node/other",
	}
	for _, p := range others {
		writeFile(t, filepath.Join(root, p), "keep")
	}
	if err := os.MkdirAll(filepath.Join(root, "sys/class/net/cni0"), 0o755); err != nil {
		t.Fatal(err)
	}
	return others
}

// linkDeleter records the links it is asked to delete, and removes them
// from the root's /sys/class/net.
type linkDeleter struct {
	root    string
	deleted []string
	err     error
}

func (d *linkDeleter) delete(_ context.Context, name string) error {
	d.deleted = append(d.deleted, name)
	if d.err != nil {
		return d.err
	}
	return os.Remove(filepath.Join(d.root, "sys/class/net", name))
}

func checkK3sCleaned(t *testing.T, root string, others []string, d *linkDeleter) {
	t.Helper()
	for _, p := range K3sIdentity {
		if _, err := os.Lstat(filepath.Join(root, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
	for _, p := range others {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
	if !slices.Equal(d.deleted, []string{"cni0"}) {
		t.Errorf("deleted links %v, want cni0", d.deleted)
	}
}

func TestLeaveRemovesK3sIdentity(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	others := k3sMachine(t, root)
	got := FindK3sLeftovers(o)
	if len(got.Files) != len(K3sIdentity) || !got.Bridge {
		t.Fatalf("FindK3sLeftovers before leave = %+v", got)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	checkK3sCleaned(t, root, others, d)
	if got := FindK3sLeftovers(o); len(got.Files) != 0 || got.Bridge {
		t.Fatalf("FindK3sLeftovers after leave = %+v", got)
	}
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err != nil {
		t.Fatalf("join after leave: %v", err)
	}
}

// Some files missing and no bridge is fine.
func TestLeaveK3sIdentityPartlyThere(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, K3sIdentity[2]), "x")
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, K3sIdentity[2])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s still there: %v", K3sIdentity[2], err)
	}
	if len(d.deleted) != 0 {
		t.Fatalf("deleted %v with no bridge", d.deleted)
	}
}

// A borrowed process leave cannot kill keeps k3s's identity and the bridge.
func TestLeaveBorrowedKeepsK3sIdentity(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	o.KillWait = 50e6
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	k3sMachine(t, root)
	writeFile(t, filepath.Join(root, "sys/fs/cgroup/kubepods/cgroup.events"), "populated 1\n")
	if _, err := Leave(context.Background(), o); !errors.Is(err, ErrBorrowedRunning) {
		t.Fatalf("leave: %v, want ErrBorrowedRunning", err)
	}
	for _, p := range K3sIdentity {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
	if len(d.deleted) != 0 {
		t.Errorf("deleted %v", d.deleted)
	}
}

// A bridge leave cannot delete fails it, and install.json stays so leave can
// run again.
func TestLeaveBridgeFails(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root, err: errors.New("operation not permitted")}
	o.DeleteLink = d.delete
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	k3sMachine(t, root)
	_, err := Leave(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "cni0") {
		t.Fatalf("leave: %v, want an error naming cni0", err)
	}
	if _, err := os.Stat(filepath.Join(root, ManifestPath)); err != nil {
		t.Fatalf("install.json gone: %v", err)
	}
	d.err = nil
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatalf("second leave: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ManifestPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("install.json still there: %v", err)
	}
}

// leave without install.json removes them too.
func TestLeaveRecoversRemovesK3sIdentity(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	others := k3sMachine(t, root)
	if err := os.Remove(filepath.Join(root, ManifestPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	checkK3sCleaned(t, root, others, d)
}

func TestJoinRefusesK3sLeftovers(t *testing.T) {
	root := newRoot(t)
	k3sMachine(t, root)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	before := snapshot(t, root)
	asked := false
	_, err := Join(context.Background(), o, func() (string, error) { asked = true; return "scav_TOKEN1", nil })
	if err == nil {
		t.Fatal("join succeeded over k3s's leftover identity")
	}
	for _, s := range []string{"--force-clean", K3sIdentity[0], "cni0"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error does not name %s: %v", s, err)
		}
	}
	if asked {
		t.Error("asked for the token before refusing")
	}
	if len(d.deleted) != 0 {
		t.Errorf("deleted %v", d.deleted)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestJoinForceClean(t *testing.T) {
	root := newRoot(t)
	others := k3sMachine(t, root)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	o.ForceClean = true
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	checkK3sCleaned(t, root, others, d)
}

// A bridge alone, with no identity, does not stop join.
func TestJoinBridgeOnly(t *testing.T) {
	root := newRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "sys/class/net/cni0"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	d := &linkDeleter{root: root}
	o.DeleteLink = d.delete
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if len(d.deleted) != 0 {
		t.Errorf("deleted %v", d.deleted)
	}
}
