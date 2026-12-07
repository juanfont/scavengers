package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
)

// fakeOwner is an api.OwnerHandler that records what it was asked.
type fakeOwner struct {
	mu       sync.Mutex
	reclaim  api.Reply
	release  api.Reply
	ops      []string
	ended    chan string
	sessions int
}

func (f *fakeOwner) record(op string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, op)
}

func (f *fakeOwner) Status() api.Reply {
	f.record("status")
	return api.Reply{OK: true, Phase: "owner-held", Holds: []string{"owner", "pause"}, Inflight: 2}
}
func (f *fakeOwner) Pause() api.Reply  { f.record("pause"); return api.Reply{OK: true} }
func (f *fakeOwner) Resume() api.Reply { f.record("resume"); return api.Reply{OK: true} }
func (f *fakeOwner) Release() api.Reply {
	f.record("release")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.release.OK && f.release.Error == "" {
		return api.Reply{OK: true, Cooldown: "10m0s"}
	}
	return f.release
}
func (f *fakeOwner) Reclaim(context.Context) api.Reply {
	f.record("reclaim")
	return f.reclaim
}
func (f *fakeOwner) BeginExec(context.Context) (string, api.Reply) {
	f.record("exec")
	f.mu.Lock()
	f.sessions++
	f.mu.Unlock()
	return "s1", f.reclaim
}
func (f *fakeOwner) EndExec(s string) { f.ended <- s }

func serve(t *testing.T) *fakeOwner {
	t.Helper()
	dir, err := os.MkdirTemp("", "scavcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f := &fakeOwner{
		ended:   make(chan string, 4),
		reclaim: api.Reply{OK: true, Phases: map[string]string{"total": "1.5s"}},
	}
	go api.ServeOwner(l, f)
	t.Setenv(EnvOwnerSocket, path)
	return f
}

func run(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = Main(args, &o, &e)
	return code, o.String(), e.String()
}

func (f *fakeOwner) waitEnded(t *testing.T) {
	t.Helper()
	select {
	case s := <-f.ended:
		if s != "s1" {
			t.Fatalf("ended %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session never ended")
	}
}

func TestExecExitCode(t *testing.T) {
	f := serve(t)
	code, _, _ := run("exec", "--", "sh", "-c", "exit 3")
	if code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	f.waitEnded(t)
}

func TestExecRunsCommandWithOutput(t *testing.T) {
	f := serve(t)
	code, out, errOut := run("exec", "--", "sh", "-c", "echo hi")
	if code != 0 || out != "hi\n" {
		t.Fatalf("exit %d, out %q", code, out)
	}
	if strings.Contains(errOut, "restarted") {
		t.Fatalf("restart warning without a restart: %q", errOut)
	}
	f.waitEnded(t)
}

// serveDropping is an owner socket that grants an exec session and then
// closes the connection, as an agent that restarts does.
func serveDropping(t *testing.T, after time.Duration) {
	t.Helper()
	dir, err := os.MkdirTemp("", "scavcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil || !strings.Contains(line, `"exec"`) {
					return
				}
				c.Write([]byte(`{"ok":true,"phases":{"total":"1ms"}}` + "\n"))
				time.Sleep(after)
			}()
		}
	}()
	t.Setenv(EnvOwnerSocket, path)
}

func TestExecWarnsWhenAgentRestarts(t *testing.T) {
	serveDropping(t, 100*time.Millisecond)
	code, out, errOut := run("exec", "--", "sh", "-c", "sleep 0.5; echo done; exit 4")
	if code != 4 || out != "done\n" {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
	const warn = "the agent restarted during the session, run scav release when you are done\n"
	if n := strings.Count(errOut, warn); n != 1 {
		t.Fatalf("warning %d times in %q", n, errOut)
	}
	if strings.ContainsAny(errOut, "–—") {
		t.Fatalf("dash in %q", errOut)
	}
}

func TestExecRefused(t *testing.T) {
	f := serve(t)
	f.reclaim = api.Reply{Error: "gpu still busy"}
	code, out, errOut := run("exec", "--", "sh", "-c", "echo ran")
	if code != 1 || out != "" || !strings.Contains(errOut, "reclaim failed: gpu still busy") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

func TestExecMissingCommand(t *testing.T) {
	f := serve(t)
	code, _, errOut := run("exec", "--", "/nonexistent/scav-test-cmd")
	if code != 127 || errOut == "" {
		t.Fatalf("exit %d, err %q", code, errOut)
	}
	f.waitEnded(t)
}

// TestHelperProcess runs Main in a child process for the signal test.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("SCAV_CLI_HELPER") != "1" {
		t.Skip("helper")
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	os.Exit(Main(args, os.Stdout, os.Stderr))
}

func TestExecReleasesOnSignal(t *testing.T) {
	f := serve(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "--",
		"exec", "--", "sh", "-c", "echo ready; exec sleep 30")
	cmd.Env = append(os.Environ(), "SCAV_CLI_HELPER=1")
	// Its own process group, as a terminal's foreground job.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("read %q, %v", line, err)
	}
	// Ctrl-C: the terminal signals the whole foreground group.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	f.waitEnded(t)
	err = cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 128+int(syscall.SIGINT) {
		t.Fatalf("wait = %v, want exit %d", err, 128+int(syscall.SIGINT))
	}
}

func TestReclaim(t *testing.T) {
	f := serve(t)
	code, out, _ := run("reclaim", "--wait")
	if code != 0 || out != "machine is yours (1.5s)\n" {
		t.Fatalf("exit %d, out %q", code, out)
	}
	f.reclaim = api.Reply{Error: "pid 7 still on gpu"}
	code, out, errOut := run("reclaim")
	if code != 1 || out != "" || errOut != "reclaim failed: pid 7 still on gpu\n" {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

func TestStatus(t *testing.T) {
	serve(t)
	code, out, _ := run("status")
	want := "phase: owner-held\nholds: owner, pause\nin flight: 2\n"
	if code != 0 || out != want {
		t.Fatalf("exit %d, out %q", code, out)
	}
}

func TestShortCommands(t *testing.T) {
	serve(t)
	for cmd, want := range map[string]string{
		"pause":   "paused\n",
		"resume":  "lending resumed\n",
		"release": "released, lending again in 10 minutes\n",
	} {
		code, out, _ := run(cmd)
		if code != 0 || out != want {
			t.Fatalf("%s: exit %d, out %q", cmd, code, out)
		}
	}
}

// scav release says the agent's own cooldown.
func TestReleaseSaysCooldown(t *testing.T) {
	f := serve(t)
	for cooldown, want := range map[string]string{
		"5s":    "released, lending again in 5 seconds\n",
		"1m0s":  "released, lending again in 1 minute\n",
		"1m30s": "released, lending again in 1m30s\n",
		"":      "released\n",
	} {
		f.mu.Lock()
		f.release = api.Reply{OK: true, Cooldown: cooldown}
		f.mu.Unlock()
		code, out, _ := run("release")
		if code != 0 || out != want {
			t.Fatalf("cooldown %q: exit %d, out %q, want %q", cooldown, code, out, want)
		}
	}
}

func TestUsage(t *testing.T) {
	serve(t)
	for _, args := range [][]string{nil, {"frobnicate"}, {"exec"}, {"exec", "--"}, {"status", "extra"}, {"reclaim", "--now"}} {
		code, out, errOut := run(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage") {
			t.Fatalf("%v: exit %d, out %q, err %q", args, code, out, errOut)
		}
	}
}

func TestNoAgent(t *testing.T) {
	t.Setenv(EnvOwnerSocket, filepath.Join(t.TempDir(), "none.sock"))
	code, out, errOut := run("status")
	if code != 1 || out != "" || !strings.Contains(errOut, "cannot reach the agent") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

func TestNoDashes(t *testing.T) {
	for _, s := range []string{usage} {
		if strings.ContainsAny(s, "–—") {
			t.Fatalf("dash in %q", s)
		}
	}
}

// serveDying is an agent that reads each request and closes the
// connection without answering, as an agent that dies mid-request.
func serveDying(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "scavcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadString('\n')
			}()
		}
	}()
	t.Setenv(EnvOwnerSocket, path)
}

func TestReclaimSaysAgentStopped(t *testing.T) {
	serveDying(t)
	const want = "reclaim failed: the agent stopped before answering, check scav status\n"
	code, out, errOut := run("reclaim", "--wait")
	if code != 1 || out != "" || errOut != want {
		t.Fatalf("reclaim: exit %d, out %q, err %q", code, out, errOut)
	}
	code, out, errOut = run("exec", "--", "sh", "-c", "echo ran")
	if code != 1 || out != "" || errOut != want {
		t.Fatalf("exec: exit %d, out %q, err %q", code, out, errOut)
	}
}
