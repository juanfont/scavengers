package join

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// K3sIdentity are the files k3s v1.37.3's agent writes to sign in as its
// node, from pkg/agent/config: the CAs it trusts, the client and serving
// certificates with their keys, the kubeconfigs that use them, and the node
// password the server checks the node name against. A new incarnation has a
// new node name, and the server refuses the old certificates and password
// for it, so leave removes them. Everything else under /var/lib/rancher/k3s
// stays, images and containerd's data among it, so joining again pulls
// nothing.
//
// Removing them also means an owner who leaves keeps no k3s client
// certificate that still works. A retired machine that kept them is handled
// by the server, which deletes the Node and never labels it.
var K3sIdentity = []string{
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

// Bridge is the pod bridge the island CNI makes. It keeps the old pod range
// after leave, and pods on a new range cannot start on it.
const Bridge = "cni0"

// IslandIPAMDir holds host-local's leases on Scav's island network.
const IslandIPAMDir = "/var/lib/cni/networks/scav-island"

// K3sLeftovers is what of k3s's node identity and the pod bridge is on the
// machine. Bridge is set only for a cni0 that is Scav's, the one leave and
// join --force-clean delete.
type K3sLeftovers struct {
	Files  []string
	Bridge bool
}

// FindK3sLeftovers reports which K3sIdentity files are there and whether
// Scav's bridge is.
func FindK3sLeftovers(o Options) K3sLeftovers {
	o = o.withDefaults()
	var l K3sLeftovers
	for _, p := range K3sIdentity {
		if _, err := os.Lstat(o.path(p)); err == nil {
			l.Files = append(l.Files, p)
		}
	}
	l.Bridge = bridgeThere(o) && islandThere(o)
	return l
}

func bridgeThere(o Options) bool {
	_, err := os.Lstat(o.path("/sys/class/net/" + Bridge))
	return err == nil
}

// islandThere reports whether Scav's island CNI is on the machine: the
// conflist join writes, or host-local's leases on the island network. A cni0
// without either may be the owner's own, from flannel or microk8s, and
// stays.
func islandThere(o Options) bool {
	for _, p := range []string{CNIConfPath, IslandIPAMDir} {
		if _, err := os.Lstat(o.path(p)); err == nil {
			return true
		}
	}
	return false
}

// checkLinkTool fails when Scav's bridge is there and o cannot delete it, so
// leave and join fail before they change anything.
func checkLinkTool(o Options) error {
	if o.linkTool == nil || !bridgeThere(o) || !islandThere(o) {
		return nil
	}
	if err := o.linkTool(); err != nil {
		return fmt.Errorf("the ip command is needed to delete the %s bridge, and it is not on PATH: %w", Bridge, err)
	}
	return nil
}

// cleanK3s removes the K3sIdentity files, deletes Scav's bridge and removes
// host-local's leases on the island network. Pods killed by leave never got
// a CNI DEL, so their leases would hold addresses in a range the server may
// hand out again. A cni0 that is not Scav's stays, with a warning. Anything
// already gone is fine.
func cleanK3s(ctx context.Context, o Options) error {
	ours := islandThere(o)
	for _, p := range K3sIdentity {
		full := o.path(p)
		if err := os.Remove(full); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("removing k3s's node identity: %w", err)
		}
		if err := syncDir(filepath.Dir(full)); err != nil {
			return err
		}
	}
	if bridgeThere(o) {
		if !ours {
			fmt.Fprintf(o.Stderr, "kept the %s bridge, Scav's island CNI is not on this machine, so it may be another network's\n", Bridge)
		} else if err := o.DeleteLink(ctx, Bridge); err != nil && bridgeThere(o) {
			return fmt.Errorf("deleting the %s bridge: %w", Bridge, err)
		}
	}
	if err := os.RemoveAll(o.path(IslandIPAMDir)); err != nil {
		return fmt.Errorf("removing the island's address leases: %w", err)
	}
	return nil
}

// refuseK3sLeftovers refuses k3s's node identity left by an older leave or
// by a k3s the owner runs. join.json is not there when this runs.
func refuseK3sLeftovers(o Options) error {
	l := FindK3sLeftovers(o)
	if len(l.Files) == 0 {
		return nil
	}
	return fmt.Errorf("k3s's node identity files are on this machine, at %s. The server refuses them for a new node. scav join --force-clean removes those files, and Scav's own %s bridge if it is there. If you run k3s yourself on this machine, stop or remove it first",
		strings.Join(l.Files, ", "), Bridge)
}

// ipOnPath checks the ip command ipLinkDelete runs is there.
func ipOnPath() error {
	_, err := exec.LookPath("ip")
	return err
}

// ipLinkDelete deletes a network link with ip.
func ipLinkDelete(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "link", "delete", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip link delete %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
