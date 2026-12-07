// Package k3shost sets up the server host for k3s and runs the k3s server, as
// README.md's server host section describes.
package k3shost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// VIPLink is the dummy interface that carries VIP.
	VIPLink = "scav-vip"
	// VIP is the API server's virtual address. Agents reach it over the
	// tailnet.
	VIP = "198.18.0.1"

	cniConfPath = "etc/cni/net.d/10-island.conflist"
	cniBinPath  = "opt/cni/bin"
	// k3sCNIDir is where k3s unpacks its CNI plugins.
	k3sCNIDir = "/var/lib/rancher/k3s/data/cni"
)

// nftTable keeps TCP to 6443 and 6444 to this host and the server node's
// pods. The first two lines declare and delete the table, so loading it again
// replaces it in one transaction instead of adding a second rule.
const nftTable = `table inet scav-apiserver
delete table inet scav-apiserver
table inet scav-apiserver {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname != { "lo", "cni0" } tcp dport { 6443, 6444 } drop
  }
}
`

// Runner runs the host's ip and nft.
type Runner interface {
	LookPath(name string) (string, error)
	// Run runs name with stdin. A failed run's error carries its output.
	Run(ctx context.Context, stdin, name string, args ...string) error
}

// ExecRunner runs commands on this host.
type ExecRunner struct{}

func (ExecRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// Host is the server host k3s runs on.
type Host struct {
	Runner Runner
	// Euid is os.Geteuid when nil.
	Euid func() int
	// PodCIDR is the server node's own pod range.
	PodCIDR netip.Prefix
	// Root prefixes the CNI paths. It is empty in production.
	Root string
}

// Setup checks the host, then puts VIP on VIPLink, loads the nftables table
// and writes the server node's CNI config. A host without root, ip, nft,
// nf_tables or the dummy link type fails before anything is changed, with an error naming
// what is missing. Each step can run again.
func (h *Host) Setup(ctx context.Context) error {
	if err := h.check(ctx); err != nil {
		return err
	}
	if err := h.addLink(ctx); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"addr", "replace", VIP + "/32", "dev", VIPLink},
		{"link", "set", VIPLink, "up"},
	} {
		if err := h.Runner.Run(ctx, "", "ip", args...); err != nil {
			return fmt.Errorf("k3s host: %w", err)
		}
	}
	if err := h.Runner.Run(ctx, nftTable, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("k3s host: loading the scav-apiserver table: %w", err)
	}
	if err := h.writeCNI(); err != nil {
		return fmt.Errorf("k3s host: %w", err)
	}
	return nil
}

// check finds what the host lacks without changing anything.
func (h *Host) check(ctx context.Context) error {
	euid := os.Geteuid
	if h.Euid != nil {
		euid = h.Euid
	}
	if euid() != 0 {
		return errors.New("k3s host: root missing, run scav-server serve as root")
	}
	for _, name := range []string{"ip", "nft"} {
		if _, err := h.Runner.LookPath(name); err != nil {
			return fmt.Errorf("k3s host: %s missing", name)
		}
	}
	// nft runs without nf_tables in the kernel, but then cannot load a table.
	if err := h.Runner.Run(ctx, "", "nft", "list", "tables"); err != nil {
		return fmt.Errorf("k3s host: nf_tables missing: %w", err)
	}
	// Anything else there belongs to another CNI. Replacing it with the link
	// would break that.
	bin := h.path(cniBinPath)
	st, err := os.Lstat(bin)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("k3s host: %w", err)
	case st.Mode()&fs.ModeSymlink != 0:
		if link, err := os.Readlink(bin); err != nil || link != k3sCNIDir {
			return fmt.Errorf("k3s host: /%s links to %q, the server node needs it to link to %s", cniBinPath, link, k3sCNIDir)
		}
	case st.IsDir():
		return fmt.Errorf("k3s host: /%s is a directory, the server node needs it to link to %s", cniBinPath, k3sCNIDir)
	default:
		return fmt.Errorf("k3s host: /%s is a file, the server node needs it to link to %s", cniBinPath, k3sCNIDir)
	}
	return nil
}

// addLink adds VIPLink unless it is there. It is the last check: if the
// kernel has no dummy link type, nothing else has been changed yet.
func (h *Host) addLink(ctx context.Context) error {
	if h.Runner.Run(ctx, "", "ip", "link", "show", VIPLink) == nil {
		return nil
	}
	if err := h.Runner.Run(ctx, "", "ip", "link", "add", VIPLink, "type", "dummy"); err != nil {
		return fmt.Errorf("k3s host: dummy link type missing: %w", err)
	}
	return nil
}

// conflist is the server node's bridge on its own pod range, since flannel is
// off.
func (h *Host) conflist() string {
	return `{"cniVersion":"1.0.0","name":"island","plugins":[
 {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
  "ipam":{"type":"host-local","ranges":[[{"subnet":"` + h.PodCIDR.String() + `"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
 {"type":"portmap","capabilities":{"portMappings":true}}]}
`
}

func (h *Host) writeCNI() error {
	if err := WriteFile(h.path(cniConfPath), []byte(h.conflist()), 0o644); err != nil {
		return err
	}
	bin := h.path(cniBinPath)
	if link, err := os.Readlink(bin); err == nil && link == k3sCNIDir {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		return err
	}
	tmp := bin + ".scav-tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(k3sCNIDir, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, bin)
}

func (h *Host) path(rel string) string { return filepath.Join(h.Root, "/", rel) }

// WriteFile writes data to path through a temp file, fsync and rename, unless
// path already holds data with mode perm.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm() == perm {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".scav-tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
