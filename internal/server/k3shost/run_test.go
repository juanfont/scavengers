package k3shost

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func TestK3sServerArgs(t *testing.T) {
	got := ServerArgs("/var/lib/scav-server/authz/authz.yaml", "/etc/rancher/k3s/k3s.yaml")
	want := []string{
		"server",
		"--flannel-backend=none",
		"--advertise-address=198.18.0.1",
		"--tls-san=198.18.0.1",
		"--bind-address=198.18.0.1",
		"--kube-controller-manager-arg=allocate-node-cidrs=false",
		"--cluster-cidr=10.40.0.0/13",
		"--disable", "traefik",
		"--disable", "metrics-server",
		"--disable", "servicelb",
		"--kube-apiserver-arg=authorization-config=/var/lib/scav-server/authz/authz.yaml",
		"--write-kubeconfig=/etc/rancher/k3s/k3s.yaml",
	}
	if !slices.Equal(got, want) {
		t.Errorf("args:\n%q\nwant:\n%q", got, want)
	}
}

func logFile(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, "k3s.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestOpenLogKeepsOneOlderRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k3s.log")
	for _, run := range []string{"one", "two", "three"} {
		f, err := openLog(path)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(run + "\n")
		f.Close()
	}
	if b, _ := os.ReadFile(path); string(b) != "three\n" {
		t.Errorf("k3s.log = %q", b)
	}
	if b, _ := os.ReadFile(path + ".1"); string(b) != "two\n" {
		t.Errorf("k3s.log.1 = %q", b)
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Error("a third log was kept")
	}
}

func TestOpenLogFailsAtOnce(t *testing.T) {
	if _, err := openLog(filepath.Join(t.TempDir(), "missing", "k3s.log")); err == nil {
		t.Fatal("opened a log in a directory that does not exist")
	}
}

// script writes an executable shell script and returns its path.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k3s")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func lines(path string) int {
	b, _ := os.ReadFile(path)
	return strings.Count(string(b), "\n")
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServerRestartsK3sThatExits(t *testing.T) {
	dir := t.TempDir()
	starts := filepath.Join(dir, "starts")
	s := &Server{
		Binary:       script(t, "echo start >> "+starts+"\nexit 1\n"),
		Log:          logFile(t, dir),
		RestartDelay: 20 * time.Millisecond,
		StopGrace:    time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { s.Run(ctx); done <- nil }()
	waitUntil(t, 5*time.Second, func() bool { return lines(starts) >= 3 })
	cancel()
	<-done
}

func TestServerStopsK3sWithSIGTERM(t *testing.T) {
	dir := t.TempDir()
	started, term := filepath.Join(dir, "started"), filepath.Join(dir, "term")
	s := &Server{
		Binary:       script(t, "trap 'echo term > "+term+"; exit 0' TERM\necho > "+started+"\nwhile :; do sleep 0.05; done\n"),
		Args:         []string{"server"},
		Log:          logFile(t, dir),
		RestartDelay: time.Hour,
		StopGrace:    10 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { s.Run(ctx); done <- nil }()
	waitUntil(t, 5*time.Second, func() bool { return lines(started) == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after SIGTERM")
	}
	if lines(term) != 1 {
		t.Error("k3s did not get SIGTERM")
	}
}

func TestServerKillsK3sAfterTheGrace(t *testing.T) {
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	s := &Server{
		Binary:       script(t, "trap '' TERM\necho > "+started+"\nwhile :; do sleep 0.05; done\n"),
		Log:          logFile(t, dir),
		RestartDelay: time.Hour,
		StopGrace:    200 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { s.Run(ctx); done <- nil }()
	waitUntil(t, 5*time.Second, func() bool { return lines(started) == 1 })
	stopped := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the grace")
	}
	if d := time.Since(stopped); d < 200*time.Millisecond {
		t.Errorf("killed after %v, before the grace", d)
	}
}

func TestServerLogsK3sOutput(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "k3s.log")
	s := &Server{
		Binary:       script(t, "echo hello from k3s\nexit 0\n"),
		Log:          logFile(t, dir),
		RestartDelay: time.Hour,
		StopGrace:    time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { s.Run(ctx); done <- nil }()
	waitUntil(t, 5*time.Second, func() bool {
		b, _ := os.ReadFile(logPath)
		return strings.Contains(string(b), "hello from k3s")
	})
	cancel()
	<-done
}

func TestNodeReady(t *testing.T) {
	node := func(status corev1.ConditionStatus) corev1.Node {
		return corev1.Node{Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionFalse},
			{Type: corev1.NodeReady, Status: status},
		}}}
	}
	if anyReady(nil) {
		t.Error("no nodes is Ready")
	}
	if anyReady([]corev1.Node{node(corev1.ConditionFalse), node(corev1.ConditionUnknown)}) {
		t.Error("nodes not Ready counted as Ready")
	}
	if !anyReady([]corev1.Node{node(corev1.ConditionFalse), node(corev1.ConditionTrue)}) {
		t.Error("a Ready node not counted")
	}
}
