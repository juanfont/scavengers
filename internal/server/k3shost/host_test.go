package k3shost

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner stands in for ip and nft. It keeps the links that exist.
type fakeRunner struct {
	missing  map[string]bool // commands not on PATH
	noDummy  bool            // the kernel has no dummy link type
	links    map[string]bool
	calls    []string
	nftInput []string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{missing: map[string]bool{}, links: map[string]bool{}}
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.missing[name] {
		return "", errors.New("not found")
	}
	return "/usr/sbin/" + name, nil
}

func (f *fakeRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call)
	switch {
	case strings.HasPrefix(call, "ip link show "):
		if !f.links[args[2]] {
			return errors.New("Device does not exist")
		}
	case strings.HasPrefix(call, "ip link add "):
		if f.noDummy {
			return errors.New("Error: Unknown device type")
		}
		if f.links[args[2]] {
			return errors.New("File exists")
		}
		f.links[args[2]] = true
	case call == "nft -f -":
		f.nftInput = append(f.nftInput, stdin)
	}
	return nil
}

func (f *fakeRunner) ran(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func testHost(t *testing.T, r *fakeRunner, euid int) *Host {
	t.Helper()
	return &Host{
		Runner:  r,
		Euid:    func() int { return euid },
		PodCIDR: netip.MustParsePrefix("10.39.255.0/24"),
		Root:    t.TempDir(),
	}
}

const wantConflist = `{"cniVersion":"1.0.0","name":"island","plugins":[
 {"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"hairpinMode":true,
  "ipam":{"type":"host-local","ranges":[[{"subnet":"10.39.255.0/24"}]],"routes":[{"dst":"0.0.0.0/0"}]}},
 {"type":"portmap","capabilities":{"portMappings":true}}]}
`

func TestHostSetupIsIdempotent(t *testing.T) {
	r := newFakeRunner()
	h := testHost(t, r, 0)
	for i := range 2 {
		if err := h.Setup(context.Background()); err != nil {
			t.Fatalf("setup %d: %v", i+1, err)
		}
	}
	if n := r.ran("ip link add scav-vip type dummy"); n != 1 {
		t.Errorf("scav-vip added %d times, want once", n)
	}
	if n := r.ran("ip addr replace 198.18.0.1/32 dev scav-vip"); n != 2 {
		t.Errorf("address set %d times, want on every setup", n)
	}
	if n := r.ran("ip link set scav-vip up"); n != 2 {
		t.Errorf("link set up %d times, want on every setup", n)
	}
	if len(r.nftInput) != 2 {
		t.Fatalf("nft loaded %d times, want 2", len(r.nftInput))
	}
	// Loading the table again replaces it in one transaction instead of
	// adding a second rule.
	for _, in := range r.nftInput {
		if !strings.HasPrefix(in, "table inet scav-apiserver\ndelete table inet scav-apiserver\n") {
			t.Errorf("nft input does not replace the table:\n%s", in)
		}
		if !strings.Contains(in, `iifname != { "lo", "cni0" } tcp dport { 6443, 6444 } drop`) {
			t.Errorf("nft input lacks the drop rule:\n%s", in)
		}
	}

	got, err := os.ReadFile(filepath.Join(h.Root, "etc/cni/net.d/10-island.conflist"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != wantConflist {
		t.Errorf("conflist:\n%s\nwant:\n%s", got, wantConflist)
	}
	link, err := os.Readlink(filepath.Join(h.Root, "opt/cni/bin"))
	if err != nil || link != "/var/lib/rancher/k3s/data/cni" {
		t.Errorf("opt/cni/bin links to %q, %v", link, err)
	}
}

func TestHostSetupRewritesAChangedConflist(t *testing.T) {
	r := newFakeRunner()
	h := testHost(t, r, 0)
	path := filepath.Join(h.Root, "etc/cni/net.d/10-island.conflist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != wantConflist {
		t.Errorf("conflist not rewritten:\n%s", got)
	}
}

func TestHostSetupNamesWhatIsMissing(t *testing.T) {
	for name, tc := range map[string]struct {
		euid  int
		setup func(*fakeRunner)
		want  string
	}{
		"not root":  {1000, func(*fakeRunner) {}, "k3s host: root missing"},
		"no nft":    {0, func(r *fakeRunner) { r.missing["nft"] = true }, "k3s host: nft missing"},
		"no ip":     {0, func(r *fakeRunner) { r.missing["ip"] = true }, "k3s host: ip missing"},
		"no dummy":  {0, func(r *fakeRunner) { r.noDummy = true }, "k3s host: dummy link type missing"},
		"all three": {1000, func(r *fakeRunner) { r.missing["nft"] = true; r.noDummy = true }, "k3s host: root missing"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newFakeRunner()
			tc.setup(r)
			h := testHost(t, r, tc.euid)
			err := h.Setup(context.Background())
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			// Nothing is half set up.
			if len(r.nftInput) != 0 {
				t.Errorf("nft table loaded before the check failed")
			}
			if n := r.ran("ip addr") + r.ran("ip link set"); n != 0 {
				t.Errorf("link configured before the check failed: %v", r.calls)
			}
			if _, err := os.Stat(filepath.Join(h.Root, "etc/cni/net.d")); !os.IsNotExist(err) {
				t.Errorf("CNI config written before the check failed")
			}
		})
	}
}

func TestHostSetupRefusesARealCNIBinDir(t *testing.T) {
	r := newFakeRunner()
	h := testHost(t, r, 0)
	if err := os.MkdirAll(filepath.Join(h.Root, "opt/cni/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := h.Setup(context.Background())
	if err == nil || !strings.Contains(err.Error(), "/opt/cni/bin is a directory") {
		t.Fatalf("err = %v", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v before refusing", r.calls)
	}
}
