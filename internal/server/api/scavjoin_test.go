package api

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

// TestScavJoinAndLeave runs the agent's join and leave against these handlers,
// so the two sides agree on the wire.
func TestScavJoinAndLeave(t *testing.T) {
	e := newTestEnv(t)
	srv := httptest.NewTLSServer(e.router)
	t.Cleanup(srv.Close)
	owner := e.signIn(t, "owner@example.com", false, false)
	c := e.createMachine(t, owner, "rtx4090-24g")

	root := t.TempDir()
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
	const hookPath = "/usr/local/bin/scav-hook"
	hook := filepath.Join(root, hookPath)
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("hook"), 0o755); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(t.TempDir(), "scav")
	if err := os.WriteFile(self, []byte("scav"), 0o755); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	o := join.Options{Root: root, ServerURL: srv.URL, K3s: k3s, HookPath: hookPath, Self: self, Hostname: "gpu-box",
		Client: srv.Client(), Stderr: &warn, Iptables: dnat.NewFake(), PodFW: podfw.NewFake()}

	st, err := join.Join(t.Context(), o, func() (string, error) { return c.Token, nil })
	if err != nil {
		t.Fatal(err)
	}
	if st.MachineID != c.Machine.ID || st.NodeName != "scav-"+c.Machine.ID+"-1" || st.ControlURL != "https://hs.example.com" {
		t.Fatalf("state = %+v", st)
	}
	if got := e.state(t, st.NodeName); got != enrol.StatePending {
		t.Fatalf("state after join = %s", got)
	}

	if _, err := join.Leave(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if warn.Len() != 0 {
		t.Fatalf("warnings: %s", warn.String())
	}
	if got := e.state(t, st.NodeName); got != enrol.StateRetired {
		t.Fatalf("state after leave = %s", got)
	}
}
