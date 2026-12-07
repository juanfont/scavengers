package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// joinMachine points join and leave at a temp root and a test server.
func joinMachine(t *testing.T) (root string, srv *httptest.Server, refuse *atomic.Bool) {
	t.Helper()
	root = t.TempDir()
	cg := filepath.Join(root, "sys/fs/cgroup")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	k3s := filepath.Join(t.TempDir(), "k3s")
	if err := os.WriteFile(k3s, []byte("#!/bin/sh\necho 'k3s version "+join.K3sVersion+" (abc)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	refuse = new(atomic.Bool)
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			http.Error(w, "join token not valid", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/enrol":
			json.NewEncoder(w).Encode(joinproto.EnrolResponse{
				MachineID: "m1", NodeName: "scav-m1-1", PodCIDR: "10.40.1.0/24",
				TailnetKey: "tskey", ServerTailnetIP: "100.64.0.1", K3sToken: "K10tok",
				APIAddress: joinproto.APIAddress, ControlURL: "https://hs.example.com",
				PodMaxPIDs: 4096, Reserve: joinproto.Reserve{CPU: "2", Memory: "4Gi"},
			})
		case "/api/leave":
			w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	hook := []byte("scav-hook binary")
	sum := sha256.Sum256(hook)
	self := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(self, []byte("scav binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := joinOptions
	joinOptions = func(o *join.Options) {
		o.Root, o.K3s, o.Client, o.Iptables = root, k3s, srv.Client(), dnat.NewFake()
		// A dev build carries no hook; this stands in for a release build's.
		o.HookFile = &bundle.File{Name: join.HookName, Version: "v0.1.0", SHA256: hex.EncodeToString(sum[:]), Data: hook}
		o.Self = self
	}
	t.Cleanup(func() { joinOptions = old })
	t.Setenv(EnvOwnerSocket, "/run/scav/agent.sock")
	return root, srv, refuse
}

func withStdin(t *testing.T, s string) {
	t.Helper()
	old := stdin
	stdin = strings.NewReader(s)
	t.Cleanup(func() { stdin = old })
}

func TestJoinAndLeave(t *testing.T) {
	root, srv, _ := joinMachine(t)
	withStdin(t, "scav_SECRETTOKEN\n")
	code, out, errOut := run("join", "--server", srv.URL)
	if code != 0 || out != "joined as scav-m1-1, waiting for approval\n" {
		t.Fatalf("join exit %d, out %q, err %q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "SECRET") {
		t.Fatalf("token printed: %q %q", out, errOut)
	}
	if _, err := os.Stat(filepath.Join(root, join.StatePath)); err != nil {
		t.Fatal(err)
	}
	// Join seeds k3s's agent keys, which are part of its node identity.
	code, out, errOut = run("leave")
	if code != 0 || out != "removed k3s's node identity\n"+k3sKept+"left, removed what join wrote\n" {
		t.Fatalf("leave exit %d, out %q, err %q", code, out, errOut)
	}
	if strings.ContainsAny(out+errOut, "–—") {
		t.Fatalf("dash in %q %q", out, errOut)
	}
}

func TestJoinFailsHalfway(t *testing.T) {
	_, srv, refuse := joinMachine(t)
	refuse.Store(true)
	withStdin(t, "scav_SECRETTOKEN\n")
	code, out, errOut := run("join", "--server", srv.URL)
	if code != 1 || out != "" {
		t.Fatalf("exit %d, out %q", code, out)
	}
	if !strings.HasPrefix(errOut, "join failed: ") || !strings.Contains(errOut, "join token not valid") ||
		!strings.Contains(errOut, join.IdentityPath) || !strings.Contains(errOut, "scav leave") {
		t.Fatalf("err %q", errOut)
	}
}

func TestLeaveKeptFile(t *testing.T) {
	root, srv, _ := joinMachine(t)
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	if err := os.WriteFile(filepath.Join(root, join.CNIConfPath), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("leave")
	if code != 0 || !strings.Contains(out, "kept "+join.CNIConfPath+", it changed after join\n") ||
		!strings.HasSuffix(out, k3sKept+"left, removed what join wrote except what is listed above\n") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

// k3sKept is what leave says stays from k3s.
const k3sKept = "kept the rest of /var/lib/rancher/k3s and k3s's iptables chains. Remove them by hand if you won't run k3s again\n"

// k3sLeftovers puts k3s's node identity and the cni0 bridge under root, and
// has join and leave delete the bridge there.
func k3sLeftovers(t *testing.T, root string) {
	t.Helper()
	for _, p := range join.K3sIdentity {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, join.IslandIPAMDir), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "sys/class/net", join.Bridge)
	if err := os.MkdirAll(link, 0o755); err != nil {
		t.Fatal(err)
	}
	inner := joinOptions
	joinOptions = func(o *join.Options) {
		inner(o)
		o.DeleteLink = func(_ context.Context, name string) error {
			return os.Remove(filepath.Join(root, "sys/class/net", name))
		}
	}
}

func TestLeaveRemovesK3sIdentity(t *testing.T) {
	root, srv, _ := joinMachine(t)
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	k3sLeftovers(t, root)
	code, out, errOut := run("leave")
	want := "removed k3s's node identity and the cni0 bridge\n" + k3sKept + "left, removed what join wrote\n"
	if code != 0 || out != want {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	if left := join.FindK3sLeftovers(join.Options{Root: root}); len(left.Files) != 0 || left.Bridge {
		t.Fatalf("left %+v", left)
	}
}

func TestJoinRefusesK3sLeftovers(t *testing.T) {
	root, srv, _ := joinMachine(t)
	k3sLeftovers(t, root)
	withStdin(t, "scav_TOKEN\n")
	code, out, errOut := run("join", "--server", srv.URL)
	if code != 1 || out != "" || !strings.HasPrefix(errOut, "join failed: k3s's node identity files are on this machine") ||
		!strings.Contains(errOut, "--force-clean") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	if strings.ContainsAny(errOut, "–—") {
		t.Fatalf("dash in %q", errOut)
	}

	withStdin(t, "scav_TOKEN\n")
	code, out, errOut = run("join", "--server", srv.URL, "--force-clean")
	want := "removed k3s's node identity and the cni0 bridge\njoined as scav-m1-1, waiting for approval\n"
	if code != 0 || out != want {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	// What is left is the agent keys the new join seeded.
	left := join.FindK3sLeftovers(join.Options{Root: root})
	if left.Bridge {
		t.Fatalf("left %+v", left)
	}
	for _, p := range left.Files {
		b, err := os.ReadFile(filepath.Join(root, p))
		if !strings.HasSuffix(p, ".key") || err != nil || string(b) == "x" {
			t.Fatalf("left %s from before: %v", p, err)
		}
	}
}

// A borrowed container leave cannot kill fails it, and leave says nothing
// was removed.
func TestLeaveBorrowedRunning(t *testing.T) {
	root, srv, _ := joinMachine(t)
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	inner := joinOptions
	joinOptions = func(o *join.Options) {
		o.KillWait = 100 * time.Millisecond
		inner(o)
	}
	cg := filepath.Join(root, "sys/fs/cgroup/kubepods")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("leave")
	if code != 1 || out != "" || !strings.HasPrefix(errOut, "leave failed: borrowed containers still running, ") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(root, join.StatePath)); err != nil {
		t.Fatalf("join.json removed: %v", err)
	}
}

func TestLeaveNotJoined(t *testing.T) {
	joinMachine(t)
	code, _, errOut := run("leave")
	if code != 1 || !strings.Contains(errOut, "has not joined") {
		t.Fatalf("exit %d, err %q", code, errOut)
	}
}

func TestJoinUsage(t *testing.T) {
	joinMachine(t)
	for _, args := range [][]string{{"join"}, {"join", "--server"}, {"join", "--server", "https://x", "extra"}, {"leave", "now"}} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestJoinCAFlag(t *testing.T) {
	_, srv, _ := joinMachine(t)
	var got string
	inner := joinOptions
	joinOptions = func(o *join.Options) {
		got = o.CAFile
		inner(o)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL, "--ca", ca); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	if got != ca {
		t.Fatalf("CA file %q, want %s", got, ca)
	}
}

func TestLeaveKeptAgentState(t *testing.T) {
	root, srv, _ := joinMachine(t)
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	if err := os.WriteFile(filepath.Join(root, join.AgentStatePath), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("leave")
	want := "kept /var/lib/scav/state.json, the agent's own state. Remove it if you won't run scav again\n" +
		"removed k3s's node identity\n" + k3sKept + "left, removed what join wrote\n"
	if code != 0 || out != want {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

// A relative --ca is stored absolute, so leave finds it from anywhere.
func TestJoinCARelative(t *testing.T) {
	_, srv, _ := joinMachine(t)
	var got string
	inner := joinOptions
	joinOptions = func(o *join.Options) {
		got = o.CAFile
		inner(o)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	withStdin(t, "scav_TOKEN\n")
	if code, _, errOut := run("join", "--server", srv.URL, "--ca", "ca.pem"); code != 0 {
		t.Fatalf("join: %s", errOut)
	}
	if want := filepath.Join(dir, "ca.pem"); got != want {
		t.Fatalf("CA file %q, want %s", got, want)
	}
}
