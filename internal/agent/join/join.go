// Package join is scav join and scav leave.
//
// scav join trades a single use join token at scav-server for what the machine
// needs to join the cluster, and writes the machine's side of it. scav leave
// tells the server and removes exactly what join wrote. Both run as root on
// someone's machine, so join records every file, symlink and directory it
// creates in /var/lib/scav/install.json before creating it, and leave removes
// only what that file lists, and k3s's node identity and the pod bridge,
// named in K3sIdentity and Bridge.
//
// Files join writes:
//
//	/var/lib/scav/identity        the incarnation's ML-DSA-65 private key, the raw 32 byte seed, 0600
//	/var/lib/scav/join.json       State, without the k3s token, 0600
//	/var/lib/scav/k3s-agent.yaml  k3s agent config: server, token, node name and the pending taint, 0600
//	/etc/scav/base-spec.json      containerd's default spec with the Scav hook
//	/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/scav-gate.toml
//	                              containerd drop-in that points runc and nvidia at the base spec
//	/var/lib/rancher/k3s/agent/*.key
//	                              P-384 keys for k3s's agent, which would make P-256 ones,
//	                              part of K3sIdentity and not in install.json
//	/etc/cni/net.d/10-scav-island.conflist
//	                              island CNI: bridge cni0 and host-local on the pod range
//	/opt/cni/bin                  symlink to k3s's CNI plugins, only if /opt/cni/bin is absent
//	/var/lib/scav/bin/<version>/  the k3s and scav-hook this build carries
//	/opt/scav/bin/scav            a copy of scav, unless it runs from there
//	/etc/systemd/system/scav-agent.service
//	                              the agent's unit
//
// plus any directory above them that was missing. The base spec runs the
// extracted scav-hook, or the one given with --hook, on every container
// start. Without it no container starts.
package join

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"k8s.io/apimachinery/pkg/api/resource"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/deploy/k3s"
	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/podns"
	"github.com/juanfont/scavengers/internal/agent/statelock"
	"github.com/juanfont/scavengers/internal/extract"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/k3spki"
)

// Paths on the machine. Options.Root is put in front of each.
const (
	StateDir      = "/var/lib/scav"
	StatePath     = "/var/lib/scav/join.json"
	IdentityPath  = "/var/lib/scav/identity"
	ManifestPath  = "/var/lib/scav/install.json"
	K3sConfigPath = "/var/lib/scav/k3s-agent.yaml"
	DropInPath    = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/scav-gate.toml"
	BaseSpecPath  = "/etc/scav/base-spec.json"
	CNIConfPath   = "/etc/cni/net.d/10-scav-island.conflist"
	CNIBinPath    = "/opt/cni/bin"
	CNIBinTarget  = "/var/lib/rancher/k3s/data/cni"
	// TailnetDir is the agent's tsnet state. The agent makes it; leave
	// removes it.
	TailnetDir = "/var/lib/scav/tailnet"
	// AgentStatePath is the agent's hold state. scav agent writes it, join
	// never does, so leave keeps it.
	AgentStatePath = "/var/lib/scav/state.json"
	LockPath       = StateDir + "/" + statelock.Name
	// BinDir holds the carried k3s and scav-hook, one directory per
	// version. Join and the agent extract into it; leave removes it.
	BinDir = "/var/lib/scav/bin"
	// ScavPath is where scav is installed and the unit runs it from.
	ScavPath = "/opt/scav/bin/scav"
	// UnitPath is the agent's systemd unit.
	UnitPath = "/etc/systemd/system/scav-agent.service"
	// HookName is the hook binary's name.
	HookName      = "scav-hook"
	cgroupV2Probe = "/sys/fs/cgroup/cgroup.controllers"
)

// Defaults for Options.
const (
	DefaultK3s         = "/usr/local/bin/k3s"
	DefaultOwnerSocket = "/run/scav/agent.sock"
)

// K3sVersion is the only k3s join accepts.
const K3sVersion = "v1.37.3+k3s1"

// Unit is the agent's systemd unit. The agent exits 75 once it has updated
// itself, to be started again.
const Unit = `[Unit]
Description=Scavengers agent

[Service]
ExecStart=` + ScavPath + ` agent
KillMode=process
Restart=on-failure
RestartForceExitStatus=75
RestartSec=1

[Install]
WantedBy=multi-user.target
`

// ClusterCIDR holds every pod range the server hands out.
var ClusterCIDR = netip.MustParsePrefix("10.40.0.0/13")

var (
	nodeNameRE = regexp.MustCompile(`^scav-[a-z0-9]{1,40}-[0-9]{1,9}$`)
	hostnameRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

// Options configure Join and Leave.
type Options struct {
	// Root is put in front of every machine path. Empty means /. Tests use a
	// temp dir.
	Root string
	// ServerURL is the portal's HTTPS address, with no path.
	ServerURL string
	// K3s is the k3s binary, an absolute path used as is. Empty means
	// K3sFile, or DefaultK3s when there is none.
	K3s string
	// HookPath is the hook the base spec runs, a machine path. Empty means
	// HookFile, extracted into BinDir. With neither, join refuses.
	HookPath string
	// K3sFile and HookFile are the k3s and scav-hook this build carries. Nil
	// in a build without the release tag.
	K3sFile, HookFile *bundle.File
	// Self is the running scav, copied to ScavPath unless it is that file.
	// Default os.Executable.
	Self string
	// Hostname is sent to the server for admins to see. Default os.Hostname.
	// One the server would refuse is sent empty.
	Hostname string
	// OwnerSocket is the agent's owner socket, a machine path. leave refuses
	// while it answers. Default DefaultOwnerSocket.
	OwnerSocket string
	// CAFile is a PEM bundle of CAs to trust for the server, on top of the
	// system's. Join records it in join.json, and leave uses that when CAFile
	// is empty.
	CAFile string
	// Client talks to the server. Default a client with a 30 s timeout that
	// follows no redirects and trusts CAFile.
	Client *http.Client
	// Stderr gets warnings. Default discards them.
	Stderr io.Writer
	// Iptables removes the agent's DNAT rule on leave. Default dnat.Exec.
	Iptables dnat.Iptables
	// PodFW removes the tenant pod firewall on leave. Default podfw.Exec.
	PodFW podfw.Runner
	// CgroupRoot and ProcRoot are machine paths. Default /sys/fs/cgroup and
	// /proc. Leave kills the pods' cgroups under CgroupRoot.
	CgroupRoot, ProcRoot string
	// GPU is what leave checks for borrowed processes left on the card. Nil
	// means there is no GPU backend, and NoGPU says why.
	GPU   gpu.GPU
	NoGPU string
	// KillWait bounds how long leave waits for the pods' cgroups to empty.
	// Default 10 s.
	KillWait time.Duration
	// DeleteLink deletes a network link. Leave deletes the pod bridge with
	// it. Default runs ip link delete.
	DeleteLink func(ctx context.Context, name string) error
	// ForceClean lets join start over k3s's node identity from an earlier
	// install, removing it and the pod bridge first.
	ForceClean bool
	// linkTool checks DeleteLink can run. Set with the default DeleteLink.
	linkTool func() error
}

func (o Options) withDefaults() Options {
	if o.Root == "" {
		o.Root = "/"
	}
	if o.K3s == "" && o.K3sFile == nil {
		o.K3s = DefaultK3s
	}
	if o.Self == "" {
		o.Self = self()
	}
	if o.OwnerSocket == "" {
		o.OwnerSocket = DefaultOwnerSocket
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.Iptables == nil {
		o.Iptables = dnat.Exec{}
	}
	if o.PodFW == nil {
		o.PodFW = podfw.Exec{}
	}
	if o.CgroupRoot == "" {
		o.CgroupRoot = "/sys/fs/cgroup"
	}
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.KillWait == 0 {
		o.KillWait = 10 * time.Second
	}
	if o.DeleteLink == nil {
		o.DeleteLink, o.linkTool = ipLinkDelete, ipOnPath
	}
	return o
}

// self is the running scav. Without /proc, in a chroot for one, it is
// looked up from the command line. Empty when neither works, and join says it
// cannot read scav.
func self() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	if p, err := exec.LookPath(os.Args[0]); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
	}
	return ""
}

// client is o.Client, or the default client trusting caFile.
func (o Options) client(caFile string) (*http.Client, error) {
	if o.Client != nil {
		return o.Client, nil
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pool, err := loadCA(caFile)
		if err != nil {
			return nil, err
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: t,
		Timeout:   30 * time.Second,
		// The signature covers the path, so a redirect cannot be followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// loadCA is the system's roots plus every certificate in the PEM file path.
func loadCA(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the CA file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("the CA file %s holds no PEM certificate", path)
	}
	return pool, nil
}

// path is p on the machine under Root.
func (o Options) path(p string) string { return filepath.Join(o.Root, p) }

// State is join.json: what enrolment returned and where it came from. The agent
// reads it to come up.
type State struct {
	joinproto.EnrolResponse
	// K3sToken hides the enrol answer's k3s token from JSON, so join.json
	// never holds it: the agent holds no Kubernetes credential. Only k3s's own
	// config has the token. Join leaves this empty.
	K3sToken string `json:"k3s_token,omitempty"`
	// ServerURL is the portal address join enrolled with.
	ServerURL string `json:"server_url"`
	// CAFile is the CA bundle join trusted for the server, if any.
	CAFile string `json:"ca_file,omitempty"`
	// IncarnationID is the server's id for this install. The enrol answer does
	// not carry it today, so it stays empty and leave names the node instead.
	IncarnationID string    `json:"incarnation_id,omitempty"`
	JoinedAt      time.Time `json:"joined_at"`
}

// Load reads join.json. A missing file returns an error satisfying
// errors.Is(err, os.ErrNotExist); a corrupt one returns a different error.
func Load(path string) (State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s *State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("corrupt %s: %w", path, err)
	}
	if s == nil {
		return State{}, fmt.Errorf("corrupt %s: null document", path)
	}
	return *s, nil
}

// Save writes join.json atomically, mode 0600. The directory must exist.
func (s State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, b, 0o600)
}

// LoadIdentity reads the incarnation key: a file of exactly the 32 byte
// ML-DSA-65 seed.
func LoadIdentity(path string) (*mldsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%s is not a %d byte ML-DSA-65 seed", path, mldsa.PrivateKeySize)
	}
	return joinproto.NewPrivateKey(b)
}

// Join checks the machine, then asks readToken for the join token, enrols and
// writes the machine's side. It changes nothing until preflight passes. When it
// fails after that, its error names what it left and says to run scav leave.
func Join(ctx context.Context, o Options, readToken func() (string, error)) (State, error) {
	o = o.withDefaults()
	if _, err := Preflight(ctx, o); err != nil {
		return State{}, err
	}
	client, err := o.client(o.CAFile)
	if err != nil {
		return State{}, err
	}
	o.Client = client
	tok, err := readToken()
	if err != nil {
		return State{}, fmt.Errorf("reading the join token: %w", err)
	}
	tok = strings.TrimSpace(tok)
	if err := checkToken(tok); err != nil {
		return State{}, err
	}
	priv, err := joinproto.GenerateKey()
	if err != nil {
		return State{}, err
	}

	w := &writer{o: o}
	if err := w.stateDir(); err != nil {
		return State{}, w.halfJoined(err)
	}
	lock, err := acquire(o)
	if err != nil {
		return State{}, w.halfJoined(err)
	}
	defer lock.Release()
	// Check again now that no agent, join or leave can run beside this one.
	if w.m, err = Preflight(ctx, o); err != nil {
		return State{}, w.halfJoined(err)
	}
	if lock.Created {
		w.m.put(Entry{Kind: KindFile, Path: LockPath, SHA256: sum(nil)})
		if err := w.save(); err != nil {
			return State{}, w.halfJoined(err)
		}
	}
	if o.ForceClean {
		if err := cleanK3s(ctx, o); err != nil {
			return State{}, w.halfJoined(err)
		}
	}
	st, err := w.join(ctx, tok, priv)
	if err != nil {
		return State{}, w.halfJoined(err)
	}
	return st, nil
}

// Preflight checks the machine before join changes anything: a valid server
// address, cgroup v2, the pinned k3s, not joined already, no k3s node identity
// on the machine unless ForceClean, and no file in the way that
// join did not write. It returns install.json as it stands, empty if
// there is none.
func Preflight(ctx context.Context, o Options) (Manifest, error) {
	o = o.withDefaults()
	if _, err := serverURL(o.ServerURL); err != nil {
		return Manifest{}, err
	}
	if err := checkHook(o); err != nil {
		return Manifest{}, err
	}
	if o.CAFile != "" {
		if _, err := loadCA(o.CAFile); err != nil {
			return Manifest{}, err
		}
	}
	if err := checkStateDir(o); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	if _, err := os.Stat(o.path(cgroupV2Probe)); err != nil {
		return Manifest{}, fmt.Errorf("this machine needs cgroup v2: %w", err)
	}
	if o.K3s != "" {
		if err := checkK3s(ctx, o.K3s); err != nil {
			return Manifest{}, err
		}
	} else if o.K3sFile.Version != K3sVersion {
		return Manifest{}, fmt.Errorf("this build carries k3s %s, want %s", o.K3sFile.Version, K3sVersion)
	}
	if _, err := os.Lstat(o.path(StatePath)); err == nil {
		return Manifest{}, errors.New("this machine has joined already, run scav leave first")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	if !o.ForceClean {
		if err := refuseK3sLeftovers(o); err != nil {
			return Manifest{}, err
		}
	} else if err := checkLinkTool(o); err != nil {
		return Manifest{}, err
	}
	m, err := LoadManifest(o.path(ManifestPath))
	if errors.Is(err, os.ErrNotExist) {
		m = Manifest{}
	} else if err != nil {
		return Manifest{}, err
	}
	paths := []string{IdentityPath, K3sConfigPath, BaseSpecPath, DropInPath, CNIConfPath, UnitPath}
	if !o.runsInstalled() {
		paths = append(paths, ScavPath)
	}
	for _, p := range paths {
		if _, err := os.Lstat(o.path(p)); err == nil && !m.has(p) {
			return Manifest{}, fmt.Errorf("%s exists and scav did not write it, move it away first", p)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Manifest{}, err
		}
	}
	return m, nil
}

// checkHook checks there is a hook for the base spec: HookPath, a file on the
// machine, or a carried scav-hook.
func checkHook(o Options) error {
	if o.HookPath == "" {
		if o.HookFile == nil {
			return errors.New("this build carries no scav-hook, give its path with --hook")
		}
		return nil
	}
	if !filepath.IsAbs(o.HookPath) || filepath.Clean(o.HookPath) != o.HookPath {
		return fmt.Errorf("hook path %q must be absolute", o.HookPath)
	}
	info, err := os.Stat(o.path(o.HookPath))
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("hook %s is not there, no container could start without it", o.HookPath)
	}
	return nil
}

// runsInstalled reports whether Self is the scav at ScavPath.
func (o Options) runsInstalled() bool {
	self, err := os.Stat(o.Self)
	if err != nil {
		return false
	}
	installed, err := os.Stat(o.path(ScavPath))
	return err == nil && os.SameFile(self, installed)
}

// serverURL checks that raw is an https address with no path, and returns it
// without a trailing slash.
func serverURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return "", fmt.Errorf("server address %q is not a URL", raw)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("server address %q must be https://host", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("server address %q must have no path, the server answers at /api/enrol", raw)
	}
	return "https://" + u.Host, nil
}

func checkK3s(ctx context.Context, bin string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return fmt.Errorf("k3s %s not found or not working, install k3s %s or point --k3s at it: %w", bin, K3sVersion, err)
	}
	line, _, _ := strings.Cut(string(out), "\n")
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "k3s" || fields[1] != "version" {
		return fmt.Errorf("k3s %s gave no version, want %s", bin, K3sVersion)
	}
	if fields[2] != K3sVersion {
		return fmt.Errorf("k3s %s is %s, want %s", bin, fields[2], K3sVersion)
	}
	return nil
}

func checkToken(tok string) error {
	if tok == "" {
		return errors.New("no join token given")
	}
	if len(tok) > 256 || strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("that does not look like a join token")
	}
	return nil
}

// writer creates files and records each in install.json first.
type writer struct {
	o Options
	m Manifest
}

func (w *writer) join(ctx context.Context, tok string, priv *mldsa.PrivateKey) (State, error) {
	o := w.o
	if err := w.stateDir(); err != nil {
		return State{}, err
	}
	// Everything local goes in before the token is spent.
	if err := w.install(); err != nil {
		return State{}, err
	}
	o = w.o
	// The key is on disk before the server knows it, so leave can always sign.
	if err := w.file(IdentityPath, priv.Bytes(), 0o600); err != nil {
		return State{}, err
	}
	base, _ := serverURL(o.ServerURL)
	resp, err := enrol(ctx, o, base, joinproto.EnrolRequest{Token: tok, PublicKey: priv.PublicKey().Bytes(), Hostname: hostname(o.Hostname)}, priv)
	if err != nil {
		return State{}, err
	}
	if err := checkResponse(resp); err != nil {
		return State{}, fmt.Errorf("the server's answer is not valid: %w", err)
	}
	st := State{EnrolResponse: resp, ServerURL: base, CAFile: o.CAFile, JoinedAt: time.Now().UTC()}
	st.EnrolResponse.K3sToken = ""
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return State{}, err
	}
	if err := w.file(StatePath, b, 0o600); err != nil {
		return State{}, err
	}

	spec, err := baseSpec(o.HookPath)
	if err != nil {
		return State{}, err
	}
	files := []struct {
		path string
		b    []byte
		mode os.FileMode
	}{
		{BaseSpecPath, spec, 0o644},
		{DropInPath, k3s.DropIn, 0o644},
		{CNIConfPath, cniConfig(resp.PodCIDR), 0o644},
		{K3sConfigPath, k3sConfig(resp), 0o600},
	}
	for _, f := range files {
		if err := w.file(f.path, f.b, f.mode); err != nil {
			return State{}, err
		}
	}
	if err := w.cniBin(); err != nil {
		return State{}, err
	}
	// Last, so a join that failed earlier leaves no node identity for the
	// next one to refuse. The keys are in K3sIdentity, so leave removes
	// them.
	if err := k3spki.SeedAgent(o.path(k3spki.DefaultDataDir)); err != nil {
		return State{}, fmt.Errorf("seeding k3s's agent keys: %w", err)
	}
	return st, nil
}

// install extracts the carried k3s and scav-hook, pointing HookPath at the
// hook, copies scav to ScavPath and writes the unit.
func (w *writer) install() error {
	if w.o.K3s == "" {
		if _, err := w.extract(*w.o.K3sFile); err != nil {
			return err
		}
	}
	if w.o.HookPath == "" {
		p, err := w.extract(*w.o.HookFile)
		if err != nil {
			return err
		}
		w.o.HookPath = p
	}
	if !w.o.runsInstalled() {
		b, err := os.ReadFile(w.o.Self)
		if err != nil {
			return fmt.Errorf("reading scav to install it: %w", err)
		}
		if err := w.file(ScavPath, b, 0o755); err != nil {
			return err
		}
	}
	return w.file(UnitPath, []byte(Unit), 0o644)
}

// extract writes f into BinDir and returns its machine path. BinDir is
// recorded; what is in it is leave's to remove whatever it holds, since
// the agent extracts there too.
func (w *writer) extract(f bundle.File) (string, error) {
	if err := w.dir(BinDir); err != nil {
		return "", err
	}
	if _, err := extract.Install(w.o.path(BinDir), f); err != nil {
		return "", err
	}
	return filepath.Join(BinDir, f.Version, f.Name), nil
}

// halfJoined says what a failed join left behind.
func (w *writer) halfJoined(err error) error {
	if len(w.m.Entries) == 0 {
		return err
	}
	var paths []string
	for _, e := range w.m.Entries {
		paths = append(paths, e.Path)
	}
	return fmt.Errorf("%w\nleft on this machine: %s\nrun scav leave to remove them", err, strings.Join(paths, ", "))
}

func (w *writer) save() error { return w.m.Save(w.o.path(ManifestPath)) }

// stateDir makes /var/lib/scav and any missing parent, recording each right
// after it is made. install.json lives there, so a parent made before it
// exists is saved once it does. That only happens when /var or /var/lib is
// missing.
func (w *writer) stateDir() error {
	m, err := LoadManifest(w.o.path(ManifestPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	w.m = m
	var missing []string
	for p := StateDir; p != "/"; p = filepath.Dir(p) {
		if _, err := os.Lstat(w.o.path(p)); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append([]string{p}, missing...)
	}
	for _, p := range missing {
		mode := os.FileMode(0o755)
		if p == StateDir {
			mode = 0o700
		}
		if err := os.Mkdir(w.o.path(p), mode); errors.Is(err, os.ErrExist) {
			// Someone else made it: not ours.
			continue
		} else if err != nil {
			return err
		}
		w.m.put(Entry{Kind: KindDir, Path: p})
		if _, err := os.Lstat(w.o.path(StateDir)); err == nil {
			if err := w.save(); err != nil {
				return err
			}
		}
	}
	return checkStateDir(w.o)
}

// dir makes p and any missing parent, recording each once it is made.
func (w *writer) dir(p string) error {
	if _, err := os.Lstat(w.o.path(p)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := w.dir(filepath.Dir(p)); err != nil {
		return err
	}
	if err := os.Mkdir(w.o.path(p), 0o755); errors.Is(err, os.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	w.m.put(Entry{Kind: KindDir, Path: p})
	return w.save()
}

// file writes b to p. p must be absent or a file join wrote before.
func (w *writer) file(p string, b []byte, mode os.FileMode) error {
	if err := w.dir(filepath.Dir(p)); err != nil {
		return err
	}
	i := w.m.find(p)
	if _, err := os.Lstat(w.o.path(p)); err == nil && i < 0 {
		return fmt.Errorf("%s exists and scav did not write it", p)
	}
	var old *Entry
	if i >= 0 {
		e := w.m.Entries[i]
		old = &e
	}
	w.m.put(Entry{Kind: KindFile, Path: p, SHA256: sum(b)})
	if err := w.save(); err != nil {
		return err
	}
	if err := atomicWrite(w.o.path(p), b, mode); err != nil {
		// Nothing changed on disk, so neither does the record.
		if old != nil {
			w.m.put(*old)
		} else {
			w.m.drop(p)
		}
		if serr := w.save(); serr != nil {
			return fmt.Errorf("%w, and updating install.json: %v", err, serr)
		}
		return err
	}
	return nil
}

// cniBin links /opt/cni/bin to k3s's plugins, unless something is there.
func (w *writer) cniBin() error {
	if _, err := os.Lstat(w.o.path(CNIBinPath)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := w.dir(filepath.Dir(CNIBinPath)); err != nil {
		return err
	}
	w.m.put(Entry{Kind: KindSymlink, Path: CNIBinPath, Target: CNIBinTarget})
	if err := w.save(); err != nil {
		return err
	}
	return os.Symlink(CNIBinTarget, w.o.path(CNIBinPath))
}

// hostname is h, or the machine's own, or empty when the server would refuse it.
func hostname(h string) string {
	if h == "" {
		h, _ = os.Hostname()
	}
	if !hostnameRE.MatchString(h) {
		return ""
	}
	return h
}

func enrol(ctx context.Context, o Options, base string, req joinproto.EnrolRequest, priv *mldsa.PrivateKey) (joinproto.EnrolResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return joinproto.EnrolResponse{}, err
	}
	b, err := post(ctx, o, base, "/api/enrol", body, priv)
	if err != nil {
		return joinproto.EnrolResponse{}, fmt.Errorf("enrol: %w", err)
	}
	var resp joinproto.EnrolResponse
	if err := json.Unmarshal(b, &resp); err != nil {
		return joinproto.EnrolResponse{}, fmt.Errorf("enrol: the server's answer is not valid: %w", err)
	}
	return resp, nil
}

// post sends a signed POST and returns the body of a 200 answer.
func post(ctx context.Context, o Options, base, path string, body []byte, priv *mldsa.PrivateKey) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = joinproto.Sign(priv, http.MethodPost, path, body, time.Now())
	req.Header.Set("Content-Type", "application/json")
	res, err := o.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the server: %w", err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("reading the server's answer: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server said %d %s", res.StatusCode, firstLine(b))
	}
	return b, nil
}

// firstLine is the first line of a server's error text, printable and short.
func firstLine(b []byte) string {
	s := bufio.NewScanner(bytes.NewReader(b))
	if !s.Scan() {
		return ""
	}
	line := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s.Text())
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// checkQuantity accepts a positive Kubernetes quantity. It keeps a comma or
// anything else that is not one out of the kubelet argument.
func checkQuantity(s string) error {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return err
	}
	if q.Sign() <= 0 {
		return errors.New("not positive")
	}
	return nil
}

func checkResponse(r joinproto.EnrolResponse) error {
	if !nodeNameRE.MatchString(r.NodeName) {
		return fmt.Errorf("node name %q", r.NodeName)
	}
	p, err := netip.ParsePrefix(r.PodCIDR)
	if err != nil || !p.Addr().Is4() || p.Bits() != 24 || p.Masked() != p || !ClusterCIDR.Contains(p.Addr()) {
		return fmt.Errorf("pod range %q is not a /24 in %s", r.PodCIDR, ClusterCIDR)
	}
	if r.APIAddress != joinproto.APIAddress {
		return fmt.Errorf("api address %q, want %s", r.APIAddress, joinproto.APIAddress)
	}
	if _, err := netip.ParseAddr(r.ServerTailnetIP); err != nil {
		return fmt.Errorf("server tailnet address %q", r.ServerTailnetIP)
	}
	if u, err := url.Parse(r.ControlURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("control URL %q", r.ControlURL)
	}
	if r.PodMaxPIDs <= 0 {
		return fmt.Errorf("pod max pids %d", r.PodMaxPIDs)
	}
	if err := checkQuantity(r.Reserve.CPU); err != nil {
		return fmt.Errorf("reserve cpu %q", r.Reserve.CPU)
	}
	if err := checkQuantity(r.Reserve.Memory); err != nil {
		return fmt.Errorf("reserve memory %q", r.Reserve.Memory)
	}
	if checkToken(r.K3sToken) != nil {
		return errors.New("k3s token")
	}
	if checkToken(r.TailnetKey) != nil {
		return errors.New("tailnet key")
	}
	return nil
}

// baseSpec is the embedded spec with its hook at hookPath. A hook named
// scav-hook runs as itself; any other is scav, run as scav hook.
func baseSpec(hookPath string) ([]byte, error) {
	var spec map[string]any
	if err := json.Unmarshal(k3s.BaseSpec, &spec); err != nil {
		return nil, fmt.Errorf("embedded base spec: %w", err)
	}
	hooks, _ := spec["hooks"].(map[string]any)
	cr, _ := hooks["createRuntime"].([]any)
	if len(cr) != 1 {
		return nil, errors.New("embedded base spec has no Scav hook")
	}
	h, _ := cr[0].(map[string]any)
	if h == nil {
		return nil, errors.New("embedded base spec has no Scav hook")
	}
	h["path"] = hookPath
	if filepath.Base(hookPath) == HookName {
		h["args"] = []any{HookName}
	} else {
		h["args"] = []any{"scav", "hook"}
	}
	b, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// SpecHook is the hook path the base spec at path runs.
func SpecHook(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var spec struct {
		Hooks struct {
			CreateRuntime []struct {
				Path string `json:"path"`
			} `json:"createRuntime"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if h := spec.Hooks.CreateRuntime; len(h) != 1 || h[0].Path == "" {
		return "", fmt.Errorf("%s runs no hook", path)
	}
	return spec.Hooks.CreateRuntime[0].Path, nil
}

// SetSpecHook points the base spec at path to run hook, with the args
// baseSpec gives it, and keeps the rest of the spec as it is. The file is
// replaced atomically, so containerd never reads half of it. An update calls
// it once the new hook is in place.
func SetSpecHook(path, hook string) error {
	if !filepath.IsAbs(hook) {
		return fmt.Errorf("hook path %q must be absolute", hook)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var spec map[string]any
	if err := json.Unmarshal(b, &spec); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	hooks, _ := spec["hooks"].(map[string]any)
	cr, _ := hooks["createRuntime"].([]any)
	if len(cr) != 1 {
		return fmt.Errorf("%s runs no hook", path)
	}
	h, _ := cr[0].(map[string]any)
	if h == nil {
		return fmt.Errorf("%s runs no hook", path)
	}
	h["path"] = hook
	if filepath.Base(hook) == HookName {
		h["args"] = []any{HookName}
	} else {
		h["args"] = []any{"scav", "hook"}
	}
	out, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, append(out, '\n'), 0o644)
}

// cniConfig is the island network: a local bridge on the incarnation's pod
// range, as in spike/net.
func cniConfig(podCIDR string) []byte {
	conf := map[string]any{
		"cniVersion": "1.0.0",
		"name":       "scav-island",
		"plugins": []any{
			map[string]any{
				"type":        "bridge",
				"bridge":      "cni0",
				"isGateway":   true,
				"ipMasq":      true,
				"hairpinMode": true,
				"ipam": map[string]any{
					"type":   "host-local",
					"ranges": []any{[]any{map[string]any{"subnet": podCIDR}}},
					"routes": []any{map[string]any{"dst": "0.0.0.0/0"}},
				},
			},
			map[string]any{"type": "portmap", "capabilities": map[string]any{"portMappings": true}},
		},
	}
	b, _ := json.MarshalIndent(conf, "", "  ")
	return append(b, '\n')
}

// k3sConfig is the agent's k3s config. Values are JSON, which YAML reads as
// it is. Labels come from the server after approval, so none here. The node
// registers with the pending taint, which the server removes on approval, so
// no pod lands on it before then. Kubelet hands pods the resolv.conf the
// agent writes, which names the bridge gateway where it serves DNS. The
// kubelet limits pod pids and reserves the owner's share, both from the
// server.
func k3sConfig(r joinproto.EnrolResponse) []byte {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	return []byte("# Written by scav join. scav leave removes it.\n" +
		"server: " + q("https://"+joinproto.APIAddress) + "\n" +
		"token: " + q(r.K3sToken) + "\n" +
		"node-name: " + q(r.NodeName) + "\n" +
		"node-taint: [" + q(joinproto.PendingTaint+"=true:NoSchedule") + "]\n" +
		"resolv-conf: " + q(podns.ResolvConfPath) + "\n" +
		"kubelet-arg: [" + q(fmt.Sprintf("pod-max-pids=%d", r.PodMaxPIDs)) + ", " +
		q("system-reserved=cpu="+r.Reserve.CPU+",memory="+r.Reserve.Memory) + "]\n")
}

// ErrLocked is the answer when the state dir lock is held. The agent gives it
// too.
var ErrLocked = errors.New("the scav agent or another join or leave is running")

// acquire takes the lock the agent holds, so join and leave never run beside
// it or each other.
func acquire(o Options) (*statelock.Lock, error) {
	l, err := statelock.Acquire(o.path(StateDir))
	if errors.Is(err, statelock.ErrHeld) {
		return nil, ErrLocked
	}
	return l, err
}

// checkStateDir refuses a state dir that is not a real directory owned by
// root, or the current user in tests, and writable by no one else. A missing
// one returns an error satisfying errors.Is(err, os.ErrNotExist).
func checkStateDir(o Options) error {
	info, err := os.Lstat(o.path(StateDir))
	if err != nil {
		return err
	}
	bad := fmt.Errorf("%s must be a directory owned by root that only root can write", StateDir)
	if !info.IsDir() {
		return bad
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return bad
	}
	if info.Mode().Perm()&0o022 != 0 {
		return bad
	}
	return nil
}
