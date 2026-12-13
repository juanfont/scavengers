package join

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/agent/statelock"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// enrolServer is a stand-in for scav-server's /api/enrol and /api/leave. It
// checks every signature with joinproto.Verify, as the real handlers do.
type enrolServer struct {
	*httptest.Server
	mu sync.Mutex
	// keys maps node name to the public key it enrolled with.
	keys   map[string]*mldsa.PublicKey
	tokens []string
	leaves []joinproto.LeaveRequest
	// dropAfterEnrol records the enrolment and then drops the connection
	// without an answer, as a server dying mid-request would.
	dropAfterEnrol bool
	// refuse answers every enrol with 403.
	refuse bool
	seq    int
	bad    []string
	// control, when controlSet, replaces the control URL in the enrol answer.
	control    string
	controlSet bool
}

func newEnrolServer(t *testing.T) *enrolServer {
	t.Helper()
	s := &enrolServer{keys: map[string]*mldsa.PublicKey{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// controlURL is what the server answers as Headscale's URL. Default
// https://hs.example.com.
func (s *enrolServer) controlURL() string {
	if s.controlSet {
		return s.control
	}
	return "https://hs.example.com"
}

func (s *enrolServer) fail(format string, args ...any) {
	s.bad = append(s.bad, fmt.Sprintf(format, args...))
}

func (s *enrolServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/enrol":
		var req joinproto.EnrolRequest
		if err := json.Unmarshal(body, &req); err != nil {
			s.fail("enrol body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		pub, err := joinproto.ParsePublicKey(req.PublicKey)
		if err != nil {
			s.fail("enrol key: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := joinproto.Verify(pub, r.Header, r.Method, r.URL.EscapedPath(), body, time.Now()); err != nil {
			s.fail("enrol signature: %v", err)
			http.Error(w, "request not signed by its public key", http.StatusBadRequest)
			return
		}
		if s.refuse {
			http.Error(w, "join token not valid", http.StatusForbidden)
			return
		}
		s.tokens = append(s.tokens, req.Token)
		s.seq++
		name := fmt.Sprintf("scav-m1-%d", s.seq)
		s.keys[name] = pub
		if s.dropAfterEnrol {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(joinproto.EnrolResponse{
			MachineID:       "m1",
			NodeName:        name,
			PodCIDR:         fmt.Sprintf("10.40.%d.0/24", s.seq),
			TailnetKey:      "tskey-test",
			ServerTailnetIP: "100.64.0.1",
			K3sToken:        fmt.Sprintf("K10abc::server:tok%d", s.seq),
			APIAddress:      joinproto.APIAddress,
			ControlURL:      s.controlURL(),
			PodMaxPIDs:      4096,
			Reserve:         joinproto.Reserve{CPU: "2", Memory: "4Gi"},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/api/leave":
		var req joinproto.LeaveRequest
		if err := json.Unmarshal(body, &req); err != nil {
			s.fail("leave body: %v", err)
			http.Error(w, "not signed by a known incarnation", http.StatusUnauthorized)
			return
		}
		pub, ok := s.keys[req.NodeName]
		if !ok {
			s.fail("leave for unknown node %q", req.NodeName)
			http.Error(w, "not signed by a known incarnation", http.StatusUnauthorized)
			return
		}
		if err := joinproto.Verify(pub, r.Header, r.Method, r.URL.EscapedPath(), body, time.Now()); err != nil {
			s.fail("leave signature: %v", err)
			http.Error(w, "not signed by a known incarnation", http.StatusUnauthorized)
			return
		}
		s.leaves = append(s.leaves, req)
		json.NewEncoder(w).Encode(map[string]string{"node_name": req.NodeName, "state": "retired"})
	default:
		s.fail("unexpected %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (s *enrolServer) check(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.bad {
		t.Error(b)
	}
}

// newRoot is a machine root with cgroup v2.
func newRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "sys/fs/cgroup/cgroup.controllers"), "cpu memory pids\n")
	return root
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeK3s is a k3s binary that only answers --version.
func fakeK3s(t *testing.T, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k3s")
	script := fmt.Sprintf("#!/bin/sh\necho 'k3s version %s (0123abcd)'\necho 'go version go1.27.4'\n", version)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeFile stands in for a file a release build carries.
func fakeFile(name, version, data string) *bundle.File {
	s := sha256.Sum256([]byte(data))
	return &bundle.File{Name: name, Version: version, SHA256: hex.EncodeToString(s[:]), Data: []byte(data)}
}

// fakeSelf is the running scav that join copies to ScavPath.
func fakeSelf(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(path, []byte("scav binary\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func options(t *testing.T, root string, srv *enrolServer) (Options, *bytes.Buffer) {
	t.Helper()
	var warn bytes.Buffer
	return Options{
		Root:      root,
		ServerURL: srv.URL,
		K3s:       fakeK3s(t, K3sVersion),
		HookFile:  fakeFile(HookName, "v0.1.0", "scav-hook binary\n"),
		Self:      fakeSelf(t),
		Hostname:  "gpu-box",
		Client:    srv.Client(),
		Stderr:    &warn,
		Iptables:  dnat.NewFake(),
		PodFW:     podfw.NewFake(),
	}, &warn
}

func token(s string) func() (string, error) {
	return func() (string, error) { return s, nil }
}

// snapshot describes every path under root: kind, mode and content or target.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		desc := info.Mode().String()
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			desc += " -> " + target
		case info.Mode().IsRegular():
			b, _ := os.ReadFile(p)
			desc += " " + string(b)
		}
		out["/"+rel] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func diffSnapshots(t *testing.T, before, after map[string]string) {
	t.Helper()
	for p, d := range before {
		if a, ok := after[p]; !ok {
			t.Errorf("%s was removed", p)
		} else if a != d {
			t.Errorf("%s changed: %q, was %q", p, a, d)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was left behind", p)
		}
	}
}

func readManifest(t *testing.T, root string) Manifest {
	t.Helper()
	m, err := LoadManifest(filepath.Join(root, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestJoinWritesManifest(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	before := snapshot(t, root)

	st, err := Join(context.Background(), o, token("scav_TOKEN1"))
	if err != nil {
		t.Fatal(err)
	}
	srv.check(t)
	if st.NodeName != "scav-m1-1" || st.ServerURL != srv.URL || st.JoinedAt.IsZero() {
		t.Fatalf("state = %+v", st)
	}

	m := readManifest(t, root)
	listed := map[string]bool{}
	for _, e := range m.Entries {
		listed[e.Path] = true
	}
	after := snapshot(t, root)
	for p := range after {
		if _, ok := before[p]; ok || p == ManifestPath {
			continue
		}
		// The agent keys join seeds are k3s's node identity, which leave
		// removes by name.
		if !listed[p] && !strings.HasPrefix(p, BinDir+"/") && !slices.Contains(K3sIdentity, p) {
			t.Errorf("%s written but not in install.json", p)
		}
	}
	for _, p := range []string{IdentityPath, StatePath, DropInPath, BaseSpecPath, CNIConfPath, CNIBinPath, K3sConfigPath, "/etc/scav", "/etc/cni/net.d",
		BinDir, ScavPath, UnitPath} {
		if !listed[p] {
			t.Errorf("%s not in install.json", p)
		}
	}

	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	k3s := read(K3sConfigPath)
	for _, want := range []string{`server: "https://198.18.0.1:6443"`, `token: "K10abc::server:tok1"`, `node-name: "scav-m1-1"`,
		`node-taint: ["scav.dev/pending=true:NoSchedule"]`, `resolv-conf: "/run/scav/resolv.conf"`,
		`kubelet-arg: ["pod-max-pids=4096", "system-reserved=cpu=2,memory=4Gi"]`} {
		if !strings.Contains(k3s, want) {
			t.Errorf("k3s config lacks %s:\n%s", want, k3s)
		}
	}
	if strings.Contains(k3s, "node-label") {
		t.Errorf("k3s config sets labels:\n%s", k3s)
	}
	// The agent holds no Kubernetes credential: the k3s token is only in k3s's
	// own config, never in join.json, which the agent reads.
	if js := read(StatePath); strings.Contains(js, "K10abc") || strings.Contains(js, "k3s_token") {
		t.Errorf("join.json holds the k3s token:\n%s", js)
	}
	if st.K3sToken != "" {
		t.Errorf("Join returned the k3s token in its State")
	}
	var conf struct {
		Plugins []struct {
			Type      string `json:"type"`
			Bridge    string `json:"bridge"`
			IsGateway bool   `json:"isGateway"`
			IPMasq    bool   `json:"ipMasq"`
			Hairpin   bool   `json:"hairpinMode"`
			IPAM      struct {
				Type   string `json:"type"`
				Ranges [][]struct {
					Subnet string `json:"subnet"`
				} `json:"ranges"`
			} `json:"ipam"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal([]byte(read(CNIConfPath)), &conf); err != nil {
		t.Fatal(err)
	}
	if len(conf.Plugins) != 2 || conf.Plugins[0].Type != "bridge" || conf.Plugins[0].Bridge != "cni0" ||
		!conf.Plugins[0].IsGateway || !conf.Plugins[0].IPMasq || !conf.Plugins[0].Hairpin ||
		conf.Plugins[0].IPAM.Type != "host-local" || conf.Plugins[0].IPAM.Ranges[0][0].Subnet != "10.40.1.0/24" ||
		conf.Plugins[1].Type != "portmap" {
		t.Errorf("CNI config = %+v", conf)
	}
	if target, err := os.Readlink(filepath.Join(root, CNIBinPath)); err != nil || target != CNIBinTarget {
		t.Errorf("CNI bin link = %q, %v", target, err)
	}
	var spec struct {
		Hooks struct {
			CreateRuntime []struct {
				Path string   `json:"path"`
				Args []string `json:"args"`
			} `json:"createRuntime"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(read(BaseSpecPath)), &spec); err != nil {
		t.Fatal(err)
	}
	if h := spec.Hooks.CreateRuntime; len(h) != 1 || h[0].Path != "/var/lib/scav/bin/v0.1.0/scav-hook" ||
		len(h[0].Args) != 1 || h[0].Args[0] != "scav-hook" {
		t.Errorf("base spec hooks = %+v", spec.Hooks)
	}
	if warn.Len() != 0 {
		t.Errorf("warnings: %q", warn.String())
	}
	if !strings.Contains(read(DropInPath), `base_runtime_spec = "/etc/scav/base-spec.json"`) {
		t.Errorf("drop-in = %s", read(DropInPath))
	}
	for _, p := range []string{IdentityPath, StatePath, ManifestPath, K3sConfigPath} {
		info, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", p, info.Mode().Perm())
		}
	}
}

// TestJoinSeedsAgentKeys checks join leaves a P-384 key at every agent key
// path, so the k3s agent never makes a P-256 one, and leave removes them.
func TestJoinSeedsAgentKeys(t *testing.T) {
	root := newRoot(t)
	before := snapshot(t, root)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"client-kubelet.key", "serving-kubelet.key", "client-kube-proxy.key", "client-k3s-controller.key"} {
		p := "/var/lib/rancher/k3s/agent/" + name
		if !slices.Contains(K3sIdentity, p) {
			t.Errorf("%s is not in K3sIdentity, leave would keep it", p)
		}
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			t.Fatalf("%s: no PEM", p)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if k.Curve != elliptic.P384() {
			t.Errorf("%s: %s, want P-384", p, k.Curve.Params().Name)
		}
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestJoinHookPathFlag(t *testing.T) {
	for _, c := range []struct {
		path string
		args []string
	}{
		{"/usr/local/bin/scav", []string{"scav", "hook"}},
		{"/usr/local/bin/scav-hook", []string{"scav-hook"}},
	} {
		t.Run(c.path, func(t *testing.T) {
			root := newRoot(t)
			srv := newEnrolServer(t)
			o, _ := options(t, root, srv)
			o.HookPath = c.path
			writeFile(t, filepath.Join(root, c.path), "hook")
			if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
				t.Fatal(err)
			}
			if path, args := specHook(t, root); path != c.path || strings.Join(args, " ") != strings.Join(c.args, " ") {
				t.Errorf("base spec hook %s %v, want %s %v", path, args, c.path, c.args)
			}
			if _, err := os.Lstat(filepath.Join(root, BinDir)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("join extracted a hook it was not asked for: %v", err)
			}
		})
	}
}

// specHook is the base spec's hook path and args.
func specHook(t *testing.T, root string) (string, []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, BaseSpecPath))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Hooks struct {
			CreateRuntime []struct {
				Path string   `json:"path"`
				Args []string `json:"args"`
			} `json:"createRuntime"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	if len(spec.Hooks.CreateRuntime) != 1 {
		t.Fatalf("base spec hooks = %+v", spec.Hooks)
	}
	h := spec.Hooks.CreateRuntime[0]
	return h.Path, h.Args
}

// TestJoinExtractsAndPointsSpecAtHook checks join extracts the k3s and
// scav-hook it carries, and the base spec runs that hook, which exists.
func TestJoinExtractsAndPointsSpecAtHook(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	o.K3s = ""
	o.K3sFile = fakeFile("k3s", K3sVersion, "k3s binary\n")
	o.HookFile = fakeFile(HookName, "v0.2.0", "scav-hook binary\n")
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	path, args := specHook(t, root)
	if path != "/var/lib/scav/bin/v0.2.0/scav-hook" || len(args) != 1 || args[0] != "scav-hook" {
		t.Fatalf("base spec hook %s %v", path, args)
	}
	for p, want := range map[string]string{path: "scav-hook binary\n", "/var/lib/scav/bin/" + K3sVersion + "/k3s": "k3s binary\n"} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil || string(b) != want {
			t.Errorf("%s = %q, %v, want %q", p, b, err, want)
		}
		if info, err := os.Stat(filepath.Join(root, p)); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("%s mode %v, %v", p, info.Mode(), err)
		}
	}
}

// TestJoinRefusesWithoutHook checks join refuses before changing anything
// when it neither carries scav-hook nor is told where one is.
func TestJoinRefusesWithoutHook(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(o *Options)
		want string
	}{
		{"nothing carried", func(o *Options) { o.HookFile = nil }, "--hook"},
		{"hook flag missing", func(o *Options) { o.HookPath = "/usr/local/bin/scav-hook" }, "/usr/local/bin/scav-hook"},
		{"carried k3s wrong", func(o *Options) {
			o.K3s = ""
			o.K3sFile = fakeFile("k3s", "v1.36.0+k3s1", "k3s")
		}, K3sVersion},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := newRoot(t)
			srv := newEnrolServer(t)
			o, _ := options(t, root, srv)
			c.set(&o)
			before := snapshot(t, root)
			_, err := Join(context.Background(), o, token("scav_TOKEN1"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
			diffSnapshots(t, before, snapshot(t, root))
		})
	}
}

// TestJoinInstallsUnit checks join copies scav to ScavPath and installs the
// agent's unit, and copies nothing when scav runs from ScavPath.
func TestJoinInstallsUnit(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	const unit = `[Unit]
Description=Scavengers agent

[Service]
ExecStart=/opt/scav/bin/scav agent
KillMode=process
Restart=on-failure
RestartForceExitStatus=75
RestartSec=1

[Install]
WantedBy=multi-user.target
`
	b, err := os.ReadFile(filepath.Join(root, UnitPath))
	if err != nil || string(b) != unit {
		t.Fatalf("unit = %q, %v, want %q", b, err, unit)
	}
	if UnitPath != "/etc/systemd/system/scav-agent.service" || ScavPath != "/opt/scav/bin/scav" {
		t.Fatalf("unit at %s, scav at %s", UnitPath, ScavPath)
	}
	b, err = os.ReadFile(filepath.Join(root, ScavPath))
	if err != nil || string(b) != "scav binary\n" {
		t.Fatalf("scav = %q, %v", b, err)
	}
	if info, _ := os.Stat(filepath.Join(root, ScavPath)); info.Mode().Perm() != 0o755 {
		t.Errorf("scav mode %v", info.Mode())
	}

	// Run from ScavPath, join leaves scav where it is.
	root = newRoot(t)
	o, _ = options(t, root, srv)
	writeFile(t, filepath.Join(root, ScavPath), "installed scav\n")
	o.Self = filepath.Join(root, ScavPath)
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err != nil {
		t.Fatal(err)
	}
	if readManifest(t, root).has(ScavPath) {
		t.Error("join recorded a scav it did not write")
	}
	if b, _ := os.ReadFile(filepath.Join(root, ScavPath)); string(b) != "installed scav\n" {
		t.Errorf("scav = %q", b)
	}
}

// TestJoinRefusesForeignScav checks join will not replace a scav at
// ScavPath that it did not write.
func TestJoinRefusesForeignScav(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	writeFile(t, filepath.Join(root, ScavPath), "other scav\n")
	before := snapshot(t, root)
	_, err := Join(context.Background(), o, token("scav_TOKEN1"))
	if err == nil || !strings.Contains(err.Error(), ScavPath) {
		t.Fatalf("err = %v", err)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

// TestLeaveRemovesBinariesAndUnit checks leave removes the unit, every
// extracted version and the installed scav, even after an update changed
// them.
func TestLeaveRemovesBinariesAndUnit(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	o.K3s = ""
	o.K3sFile = fakeFile("k3s", K3sVersion, "k3s binary\n")
	before := snapshot(t, root)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	// What an update leaves: a newer version beside the first, and a new scav.
	writeFile(t, filepath.Join(root, BinDir, "v0.2.0", HookName), "newer hook")
	if err := os.WriteFile(filepath.Join(root, ScavPath), []byte("newer scav"), 0o755); err != nil {
		t.Fatal(err)
	}
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Errorf("kept = %v", kept)
	}
	for _, p := range []string{UnitPath, BinDir, ScavPath} {
		if _, err := os.Lstat(filepath.Join(root, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left: %v", p, err)
		}
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestEnrolRequestSigned(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	srv.check(t)
	priv, err := LoadIdentity(filepath.Join(root, IdentityPath))
	if err != nil {
		t.Fatal(err)
	}
	if !priv.PublicKey().Equal(srv.keys["scav-m1-1"]) {
		t.Fatal("identity on disk is not the key that enrolled")
	}
	if len(srv.tokens) != 1 || srv.tokens[0] != "scav_TOKEN1" {
		t.Fatalf("tokens = %v", srv.tokens)
	}
}

func TestEnrolRefused(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	srv.refuse = true
	o, warn := options(t, root, srv)
	_, err := Join(context.Background(), o, token("scav_SECRET"))
	if err == nil {
		t.Fatal("join succeeded")
	}
	msg := err.Error() + warn.String()
	if !strings.Contains(msg, "join token not valid") || !strings.Contains(msg, "scav leave") || !strings.Contains(msg, IdentityPath) {
		t.Errorf("error = %q", msg)
	}
	if strings.Contains(msg, "SECRET") {
		t.Errorf("token printed: %q", msg)
	}
	if _, err := os.Stat(filepath.Join(root, StatePath)); !os.IsNotExist(err) {
		t.Errorf("join.json written after a refused enrol: %v", err)
	}
}

func TestLeaveRemovesOnlyManifest(t *testing.T) {
	root := newRoot(t)
	// Things that were here before join, in the directories join writes to.
	writeFile(t, filepath.Join(root, "etc/cni/net.d/99-other.conflist"), "{}")
	writeFile(t, filepath.Join(root, "var/lib/scav/state.json"), `{"owner":true}`)
	writeFile(t, filepath.Join(root, "var/lib/scav/scav.lock"), "")
	writeFile(t, filepath.Join(root, "etc/hosts"), "127.0.0.1 localhost\n")
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)

	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	// The agent writes this one, so it is not in the manifest.
	writeFile(t, filepath.Join(root, "run/scav/resolv.conf"), "nameserver 10.42.0.1\n")
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Errorf("kept = %v", kept)
	}
	srv.check(t)
	diffSnapshots(t, before, snapshot(t, root))
}

func TestLeaveWithoutResolvConf(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatalf("leave with no resolv.conf: %v", err)
	}
}

func TestLeaveLeavesExistingCNIBin(t *testing.T) {
	root := newRoot(t)
	writeFile(t, filepath.Join(root, "opt/cni/bin/bridge"), "elf")
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	before := snapshot(t, root)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	for _, e := range readManifest(t, root).Entries {
		if strings.HasPrefix(e.Path, "/opt/cni") {
			t.Errorf("recorded %s although /opt/cni/bin existed", e.Path)
		}
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestJoinAgainAfterHalfJoin(t *testing.T) {
	root := newRoot(t)
	writeFile(t, filepath.Join(root, "etc/cni/net.d/99-other.conflist"), "{}")
	before := snapshot(t, root)

	dying := newEnrolServer(t)
	dying.dropAfterEnrol = true
	o, _ := options(t, root, dying)
	_, err := Join(context.Background(), o, token("scav_TOKEN1"))
	if err == nil {
		t.Fatal("join succeeded against a server that died")
	}
	if !strings.Contains(err.Error(), "scav leave") {
		t.Errorf("error does not say to run scav leave: %v", err)
	}
	dying.check(t)

	srv := newEnrolServer(t)
	o.ServerURL, o.Client = srv.URL, srv.Client()
	st, err := Join(context.Background(), o, token("scav_TOKEN2"))
	if err != nil {
		t.Fatalf("join after a half join: %v", err)
	}
	srv.check(t)
	priv, err := LoadIdentity(filepath.Join(root, IdentityPath))
	if err != nil {
		t.Fatal(err)
	}
	if priv.PublicKey().Equal(dying.keys["scav-m1-1"]) {
		t.Error("second join reused the first attempt's key")
	}

	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	srv.check(t)
	if len(srv.leaves) != 1 || srv.leaves[0].NodeName != st.NodeName {
		t.Errorf("leaves = %+v", srv.leaves)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestLeaveAfterHalfJoin(t *testing.T) {
	root := newRoot(t)
	before := snapshot(t, root)
	srv := newEnrolServer(t)
	srv.dropAfterEnrol = true
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil {
		t.Fatal("join succeeded")
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestPreflightRefusesBeforeChanges(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, root string, o *Options)
		want  string
	}{
		{"no k3s", func(t *testing.T, root string, o *Options) {
			o.K3s = filepath.Join(t.TempDir(), "k3s")
		}, "k3s"},
		{"wrong k3s", func(t *testing.T, root string, o *Options) {
			o.K3s = fakeK3s(t, "v1.36.0+k3s1")
		}, K3sVersion},
		{"cgroup v1", func(t *testing.T, root string, o *Options) {
			os.Remove(filepath.Join(root, "sys/fs/cgroup/cgroup.controllers"))
		}, "cgroup v2"},
		{"joined", func(t *testing.T, root string, o *Options) {
			writeFile(t, filepath.Join(root, StatePath), "{}")
		}, "scav leave"},
		{"foreign file", func(t *testing.T, root string, o *Options) {
			writeFile(t, filepath.Join(root, CNIConfPath), "{}")
		}, CNIConfPath},
		{"foreign unit", func(t *testing.T, root string, o *Options) {
			writeFile(t, filepath.Join(root, UnitPath), "[Unit]\n")
		}, UnitPath},
		{"plain url", func(t *testing.T, root string, o *Options) {
			o.ServerURL = strings.Replace(o.ServerURL, "https://", "http://", 1)
		}, "https"},
		{"url with a path", func(t *testing.T, root string, o *Options) {
			o.ServerURL += "/scav"
		}, "path"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := newRoot(t)
			srv := newEnrolServer(t)
			o, _ := options(t, root, srv)
			c.setup(t, root, &o)
			before := snapshot(t, root)
			asked := false
			_, err := Join(context.Background(), o, func() (string, error) {
				asked = true
				return "scav_TOKEN1", nil
			})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
			if asked {
				t.Error("token asked for before preflight passed")
			}
			if len(srv.tokens) != 0 {
				t.Error("server contacted")
			}
			diffSnapshots(t, before, snapshot(t, root))
		})
	}
}

func TestLeaveSigned(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	srv.check(t)
	if len(srv.leaves) != 1 || srv.leaves[0].NodeName != "scav-m1-1" {
		t.Fatalf("leaves = %+v", srv.leaves)
	}
}

func TestLeaveKeepsEditedFile(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	edited := filepath.Join(root, CNIConfPath)
	if err := os.WriteFile(edited, []byte(`{"edited":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0] != CNIConfPath {
		t.Errorf("kept = %v", kept)
	}
	if b, err := os.ReadFile(edited); err != nil || string(b) != `{"edited":true}` {
		t.Errorf("edited file = %q, %v", b, err)
	}
	for _, p := range []string{K3sConfigPath, BaseSpecPath, StatePath, IdentityPath, ManifestPath} {
		if _, err := os.Lstat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
}

func TestLeaveRefusesWhileAgentRuns(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, DefaultOwnerSocket)
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	before := snapshot(t, root)
	if _, err := Leave(context.Background(), o); err == nil || !strings.Contains(err.Error(), "stop") {
		t.Fatalf("err = %v", err)
	}
	if len(srv.leaves) != 0 {
		t.Error("told the server while the agent runs")
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestLeaveServerDown(t *testing.T) {
	root := newRoot(t)
	before := snapshot(t, root)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if want := "could not tell the server: "; !strings.Contains(warn.String(), want) ||
		!strings.Contains(warn.String(), "An admin can retire machine m1 with Retire on the portal's Machines page, or with scav-server machine retire m1\n") {
		t.Errorf("no warning to retire the machine: %q", warn.String())
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestLeaveCorruptManifest(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ManifestPath), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	if _, err := Leave(context.Background(), o); err == nil {
		t.Fatal("leave ran on a corrupt install.json")
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "join.json")
	want := State{
		EnrolResponse: joinproto.EnrolResponse{NodeName: "scav-m1-1", PodCIDR: "10.40.1.0/24"},
		ServerURL:     "https://scav.example.com",
		JoinedAt:      time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
	}
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info.Mode().Perm(), err)
	}
	if err := os.WriteFile(path, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("null state loaded")
	}
}

func TestLeaveRemovesChangedState(t *testing.T) {
	root := newRoot(t)
	before := snapshot(t, root)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	st, err := Join(context.Background(), o, token("scav_TOKEN1"))
	if err != nil {
		t.Fatal(err)
	}
	// The agent may rewrite join.json, and the key may change too.
	st.IncarnationID = "rewritten"
	if err := st.Save(filepath.Join(root, StatePath)); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{7}, mldsa.PrivateKeySize)
	if err := os.WriteFile(filepath.Join(root, IdentityPath), other, 0o600); err != nil {
		t.Fatal(err)
	}
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Errorf("kept = %v", kept)
	}
	diffSnapshots(t, before, snapshot(t, root))
	srv2 := newEnrolServer(t)
	o.ServerURL, o.Client = srv2.URL, srv2.Client()
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err != nil {
		t.Fatalf("join after leave: %v", err)
	}
}

func TestLeaveRecoversStateWithoutManifest(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, ManifestPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatalf("leave without install.json: %v", err)
	}
	if len(srv.leaves) != 1 {
		t.Errorf("server not told: %+v", srv.leaves)
	}
	for _, p := range []string{StatePath, IdentityPath} {
		if _, err := os.Lstat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
	if !strings.Contains(warn.String(), "install.json") {
		t.Errorf("no warning about the missing install.json: %q", warn.String())
	}
	if _, err := Leave(context.Background(), o); err != ErrNotJoined {
		t.Errorf("second leave: %v, want ErrNotJoined", err)
	}
}

func TestLockHeldRefuses(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	l, err := statelock.Acquire(filepath.Join(root, StateDir))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	before := snapshot(t, root)
	if _, err := Leave(context.Background(), o); err == nil || !strings.Contains(err.Error(), "the scav agent or another join or leave is running") {
		t.Fatalf("leave: %v", err)
	}
	if len(srv.leaves) != 0 {
		t.Error("server told while locked")
	}
	diffSnapshots(t, before, snapshot(t, root))

	// A fresh machine where the agent already runs.
	root = newRoot(t)
	if err := os.MkdirAll(filepath.Join(root, StateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	l2, err := statelock.Acquire(filepath.Join(root, StateDir))
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Release()
	o.Root = root
	before = snapshot(t, root)
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err == nil || !strings.Contains(err.Error(), "the scav agent or another join or leave is running") {
		t.Fatalf("join: %v", err)
	}
	if len(srv.tokens) != 1 {
		t.Error("server contacted while locked")
	}
	diffSnapshots(t, before, snapshot(t, root))
}

func TestStateDirMustBeSafe(t *testing.T) {
	cases := map[string]func(t *testing.T, root string){
		"symlink": func(t *testing.T, root string) {
			real := filepath.Join(root, "elsewhere")
			if err := os.MkdirAll(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(root, "var/lib"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(root, StateDir)); err != nil {
				t.Fatal(err)
			}
		},
		"world writable": func(t *testing.T, root string) {
			p := filepath.Join(root, StateDir)
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o777); err != nil {
				t.Fatal(err)
			}
		},
		"group writable": func(t *testing.T, root string) {
			p := filepath.Join(root, StateDir)
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o770); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t)
			setup(t, root)
			srv := newEnrolServer(t)
			o, _ := options(t, root, srv)
			before := snapshot(t, root)
			if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil || !strings.Contains(err.Error(), StateDir) {
				t.Fatalf("join: %v", err)
			}
			if _, err := Leave(context.Background(), o); err == nil || !strings.Contains(err.Error(), StateDir) {
				t.Fatalf("leave: %v", err)
			}
			if len(srv.tokens) != 0 {
				t.Error("server contacted")
			}
			diffSnapshots(t, before, snapshot(t, root))
		})
	}
}

func TestFailedMkdirNotRecorded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := newRoot(t)
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(etc, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(etc, 0o755) })
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil {
		t.Fatal("join succeeded with /etc read only")
	}
	if readManifest(t, root).has("/etc/scav") {
		t.Error("/etc/scav recorded although it was never made")
	}
}

func TestLeaveAfterHalfJoinWarns(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	srv.dropAfterEnrol = true
	o, warn := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil {
		t.Fatal("join succeeded")
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), "may or may not") || !strings.Contains(warn.String(), "scav-server machine retire") {
		t.Errorf("warning = %q", warn.String())
	}
}

// TestControlURLInEnrol checks join stores the control URL the server sent,
// and refuses an answer without a usable one.
func TestControlURLInEnrol(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	st, err := Join(context.Background(), o, token("scav_TOKEN1"))
	if err != nil {
		t.Fatal(err)
	}
	if st.ControlURL != "https://hs.example.com" {
		t.Fatalf("returned ControlURL %q", st.ControlURL)
	}
	saved, err := Load(filepath.Join(root, StatePath))
	if err != nil {
		t.Fatal(err)
	}
	if saved.ControlURL != "https://hs.example.com" {
		t.Fatalf("join.json ControlURL %q", saved.ControlURL)
	}

	for _, bad := range []string{"", "hs.example.com", "ftp://hs.example.com", "https://"} {
		root := newRoot(t)
		srv := newEnrolServer(t)
		srv.control, srv.controlSet = bad, true
		o, _ := options(t, root, srv)
		if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil || !strings.Contains(err.Error(), "control") {
			t.Errorf("control URL %q: err = %v", bad, err)
		}
	}
}

// TestLeaveRemovesDNAT checks leave takes out the agent's DNAT rule and its
// tailnet state, which the agent leaves behind when it stops or crashes.
func TestLeaveRemovesDNAT(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	ipt := dnat.NewFake()
	o.Iptables = ipt
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	ipt.Insert()
	warn.Reset()
	ts := filepath.Join(root, TailnetDir)
	if err := os.MkdirAll(filepath.Join(ts, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(ts, "tailscaled.state"), "{}")
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if ipt.Present() {
		t.Error("DNAT rule still there")
	}
	if _, err := os.Lstat(ts); !os.IsNotExist(err) {
		t.Errorf("tailnet state still there: %v", err)
	}
	if warn.Len() != 0 {
		t.Errorf("warnings: %s", warn.String())
	}

	// Without the rule, leave deletes nothing. A failing iptables warns.
	root = newRoot(t)
	o, warn = options(t, root, srv)
	ipt = dnat.NewFake()
	o.Iptables = ipt
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err != nil {
		t.Fatal(err)
	}
	ipt.SetErr(errors.New("iptables broke"))
	warn.Reset()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, c := range ipt.Calls() {
		if strings.Contains(c, " -D ") {
			t.Errorf("deleted a rule that was not there: %q", c)
		}
	}
	if !strings.Contains(warn.String(), "DNAT") {
		t.Errorf("no warning about the DNAT rule: %q", warn.String())
	}
}

// TestLeaveFinishesWhenTailnetStateStays checks tailnet state that cannot be
// removed is a warning, and leave still removes what join wrote.
func TestLeaveFinishesWhenTailnetStateStays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes anything")
	}
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(root, TailnetDir, "locked")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(locked, "f"), "x")
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	warn.Reset()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatalf("leave: %v", err)
	}
	if !strings.Contains(warn.String(), TailnetDir) {
		t.Errorf("no warning about %s: %q", TailnetDir, warn.String())
	}
	for _, p := range []string{StatePath, ManifestPath, K3sConfigPath, IdentityPath} {
		if _, err := os.Lstat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
}

// caFile writes the test server's certificate as a PEM bundle.
func caFile(t *testing.T, srv *enrolServer) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// --ca makes join and leave trust a private CA, and leave finds it in join.json.
func TestJoinAndLeaveWithCA(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	o.Client = nil

	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("join without the CA: %v, want a certificate error", err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}

	o.CAFile = caFile(t, srv)
	st, err := Join(context.Background(), o, token("scav_TOKEN2"))
	if err != nil {
		t.Fatal(err)
	}
	if st.CAFile != o.CAFile {
		t.Fatalf("state CA file %q, want %q", st.CAFile, o.CAFile)
	}
	saved, err := Load(filepath.Join(root, StatePath))
	if err != nil {
		t.Fatal(err)
	}
	if saved.CAFile != o.CAFile {
		t.Fatalf("join.json CA file %q, want %q", saved.CAFile, o.CAFile)
	}

	o.CAFile = ""
	var warn bytes.Buffer
	o.Stderr = &warn
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if warn.Len() != 0 {
		t.Fatalf("leave warned: %s", warn.String())
	}
	srv.check(t)
	if len(srv.leaves) != 1 || srv.leaves[0].NodeName != st.NodeName {
		t.Fatalf("leaves = %+v, want one for %s", srv.leaves, st.NodeName)
	}
}

// A CA file that is missing or holds no certificate is refused before join
// changes anything.
func TestJoinBadCA(t *testing.T) {
	for name, content := range map[string]*string{"missing": nil, "no certificate": ptr("not a pem\n")} {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t)
			srv := newEnrolServer(t)
			o, _ := options(t, root, srv)
			o.CAFile = filepath.Join(t.TempDir(), "ca.pem")
			if content != nil {
				writeFile(t, o.CAFile, *content)
			}
			before := snapshot(t, root)
			if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err == nil || !strings.Contains(err.Error(), "CA") {
				t.Fatalf("join: %v, want a CA error", err)
			}
			diffSnapshots(t, before, snapshot(t, root))
			if len(srv.tokens) != 0 {
				t.Fatalf("token spent: %v", srv.tokens)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// The agent's own state file is not join's, so leave keeps it, and says so
// once instead of warning that the state dir is not empty.
func TestLeaveKeepsAgentState(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, AgentStatePath), `{"holds":["owner"]}`)
	if AgentStateKept(o) != true {
		t.Fatal("AgentStateKept before leave = false")
	}
	warn.Reset()
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Fatalf("kept %v", kept)
	}
	if _, err := os.Stat(filepath.Join(root, AgentStatePath)); err != nil {
		t.Fatalf("agent state removed: %v", err)
	}
	if !AgentStateKept(o) {
		t.Fatal("AgentStateKept after leave = false")
	}
	if strings.Contains(warn.String(), StateDir) {
		t.Fatalf("leave warned about %s: %q", StateDir, warn.String())
	}
	if _, err := os.Stat(filepath.Join(root, StatePath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("join.json still there: %v", err)
	}

	os.Remove(filepath.Join(root, AgentStatePath))
	if AgentStateKept(o) {
		t.Fatal("AgentStateKept with no state file = true")
	}
}

func TestLeaveClearsServerState(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, AgentStatePath)
	since := time.Unix(1_000_000, 0)
	if err := state.Save(path, state.State{
		Holds: map[state.Reason]state.Hold{
			state.Admin: {Since: since, Note: "maintenance"},
			state.PodFW: {Since: since, Note: "iptables broke"},
			state.PodNS: {Since: since, Note: "bind failed"},
			state.Hook:  {Since: since, Note: "hook missing"},
			state.Owner: {Since: since, Note: "reclaim"},
			state.Pause: {Since: since},
		},
		NeedsReconcile: true,
		LastExchange:   since,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Holds[state.Admin]; ok || st.NeedsReconcile || !st.LastExchange.IsZero() {
		t.Fatalf("server state kept: %+v", st)
	}
	if _, ok := st.Holds[state.PodFW]; ok {
		t.Fatalf("podfw hold kept: %+v", st.Holds)
	}
	if _, ok := st.Holds[state.PodNS]; ok {
		t.Fatalf("podns hold kept: %+v", st.Holds)
	}
	if _, ok := st.Holds[state.Hook]; ok {
		t.Fatalf("hook hold kept: %+v", st.Holds)
	}
	for _, r := range []state.Reason{state.Owner, state.Pause} {
		if _, ok := st.Holds[r]; !ok {
			t.Fatalf("%s hold dropped: %+v", r, st.Holds)
		}
	}
}

// TestLeaveRemovesPodFW checks leave takes out the pod firewall chain and
// its jumps, and that a second leave with nothing left to remove is quiet.
func TestLeaveRemovesPodFW(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, warn := options(t, root, srv)
	fw := podfw.NewFake()
	o.PodFW = fw
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if err := podfw.Install(context.Background(), fw, netip.MustParsePrefix("10.40.1.0/24"), netip.MustParseAddr("10.40.1.1")); err != nil {
		t.Fatal(err)
	}
	warn.Reset()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if fw.HasChain(false) || fw.HasChain(true) || fw.Jumps(false, "INPUT") != 0 || fw.Jumps(false, "FORWARD") != 0 {
		t.Error("pod firewall still there")
	}
	if warn.Len() != 0 {
		t.Errorf("warnings: %s", warn.String())
	}

	// Already gone is no warning. A failing iptables is one, and leave finishes.
	root = newRoot(t)
	o, warn = options(t, root, srv)
	fw = podfw.NewFake()
	o.PodFW = fw
	if _, err := Join(context.Background(), o, token("scav_TOKEN2")); err != nil {
		t.Fatal(err)
	}
	warn.Reset()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if warn.Len() != 0 {
		t.Errorf("warnings with nothing to remove: %s", warn.String())
	}
	root = newRoot(t)
	o, warn = options(t, root, srv)
	fw = podfw.NewFake()
	o.PodFW = fw
	if _, err := Join(context.Background(), o, token("scav_TOKEN3")); err != nil {
		t.Fatal(err)
	}
	fw.SetErr(errors.New("iptables broke"))
	warn.Reset()
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), "pod firewall") {
		t.Errorf("no warning about the pod firewall: %q", warn.String())
	}
}

func goodResponse() joinproto.EnrolResponse {
	return joinproto.EnrolResponse{
		NodeName: "scav-m1-1", PodCIDR: "10.40.1.0/24", TailnetKey: "tskey", ServerTailnetIP: "100.64.0.1",
		K3sToken: "K10tok", APIAddress: joinproto.APIAddress, ControlURL: "https://hs.example.com",
		PodMaxPIDs: 4096, Reserve: joinproto.Reserve{CPU: "2", Memory: "4Gi"},
	}
}

func TestK3sConfigHasLimits(t *testing.T) {
	r := goodResponse()
	r.PodMaxPIDs = 1000
	r.Reserve = joinproto.Reserve{CPU: "500m", Memory: "2Gi"}
	want := `kubelet-arg: ["pod-max-pids=1000", "system-reserved=cpu=500m,memory=2Gi"]` + "\n"
	if got := string(k3sConfig(r)); !strings.Contains(got, want) {
		t.Fatalf("k3s config lacks %q:\n%s", want, got)
	}
}

func TestCheckResponseLimits(t *testing.T) {
	if err := checkResponse(goodResponse()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*joinproto.EnrolResponse){
		"no pids":       func(r *joinproto.EnrolResponse) { r.PodMaxPIDs = 0 },
		"negative pids": func(r *joinproto.EnrolResponse) { r.PodMaxPIDs = -1 },
		"no cpu":        func(r *joinproto.EnrolResponse) { r.Reserve.CPU = "" },
		"no memory":     func(r *joinproto.EnrolResponse) { r.Reserve.Memory = "" },
		"bad cpu":       func(r *joinproto.EnrolResponse) { r.Reserve.CPU = "lots" },
		"injected cpu":  func(r *joinproto.EnrolResponse) { r.Reserve.CPU = "2,memory=0" },
		"zero memory":   func(r *joinproto.EnrolResponse) { r.Reserve.Memory = "0" },
		"negative cpu":  func(r *joinproto.EnrolResponse) { r.Reserve.CPU = "-1" },
	} {
		r := goodResponse()
		mut(&r)
		if err := checkResponse(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An update rewrites the base spec and leaves scav.old next to scav. leave
// removes both.
func TestLeaveAfterUpdate(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	if err := SetSpecHook(filepath.Join(root, BaseSpecPath), "/var/lib/scav/bin/v0.2.0/scav-hook"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ScavPath+".old"), []byte("old scav"), 0o755); err != nil {
		t.Fatal(err)
	}
	kept, err := Leave(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 0 {
		t.Errorf("kept = %v", kept)
	}
	for _, p := range []string{BaseSpecPath, ScavPath, ScavPath + ".old", filepath.Dir(ScavPath)} {
		if _, err := os.Lstat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", p, err)
		}
	}
}

func TestSetSpecHook(t *testing.T) {
	spec, err := baseSpec("/var/lib/scav/bin/v0.1.0/scav-hook")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "base-spec.json")
	if err := os.WriteFile(p, spec, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SetSpecHook(p, "/var/lib/scav/bin/v0.2.0/scav-hook"); err != nil {
		t.Fatal(err)
	}
	want, err := baseSpec("/var/lib/scav/bin/v0.2.0/scav-hook")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != string(want) {
		t.Fatalf("rewritten spec differs from a fresh one:\n%s", got)
	}
	if err := SetSpecHook(p, "/usr/local/bin/scav"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), `"scav",`) || !strings.Contains(string(b), `"hook"`) {
		t.Fatalf("scav as the hook runs without scav hook:\n%s", b)
	}
	if err := SetSpecHook(p, "relative/scav-hook"); err == nil {
		t.Fatal("a relative hook path was accepted")
	}
	if err := os.WriteFile(p, []byte(`{"hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SetSpecHook(p, "/var/lib/scav/bin/v0.2.0/scav-hook"); err == nil {
		t.Fatal("a spec with no hook was given one")
	}
}

// A runtime hold is about this install's k3s, so leave drops it.
func TestLeaveClearsRuntimeHold(t *testing.T) {
	root := newRoot(t)
	srv := newEnrolServer(t)
	o, _ := options(t, root, srv)
	if _, err := Join(context.Background(), o, token("scav_TOKEN1")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, AgentStatePath)
	if err := state.Save(path, state.State{Holds: map[state.Reason]state.Hold{
		state.Runtime: {Since: time.Unix(1_000_000, 0), Note: "runtime runc runs without the Scav hook"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Leave(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Holds[state.Runtime]; ok {
		t.Fatalf("runtime hold kept: %+v", st.Holds)
	}
}
