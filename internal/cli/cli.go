// Package cli is the owner's side of scav: status, pause, resume, reclaim,
// exec and release, talking to the agent over the owner socket, and join and
// leave, which add the machine to a cluster and take it out.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
)

// EnvOwnerSocket overrides DefaultOwnerSocket.
const EnvOwnerSocket = "SCAV_OWNER_SOCKET"

// DefaultOwnerSocket is where the agent listens for the owner.
const DefaultOwnerSocket = "/run/scav/agent.sock"

const usage = `usage:
  scav status                 show the machine phase and holds
  scav pause                  stop lending until resume
  scav resume                 lend again after pause
  scav reclaim --wait         take the machine back and wait until it is yours
  scav exec -- CMD [ARGS...]  take the machine, run CMD, then give it back
  scav release                give the machine back, lending again after the cooldown
  scav join --server URL [--ca FILE] [--k3s PATH] [--hook PATH] [--force-clean]
                              join a cluster (root), the token is read from stdin.
                              --ca adds CAs for the portal only. The agent checks
                              Headscale's certificate against the system's roots.
                              --force-clean first removes k3s's node identity
                              files, and Scav's own cni0 bridge if it is there
  scav leave                  kill borrowed containers, leave the cluster, remove
                              what join wrote, k3s's node identity and the cni0
                              bridge (root, agent stopped)
  scav login --server URL [--device] [--ca FILE] [--kubeconfig FILE]
                              log in to the cluster and write a kubeconfig context
  scav token                  print a kubectl credential, used by the kubeconfig
  scav run [--team T] [--class C] [--cpu Q] [--memory Q] [--storage Q] [--uid N]
           [--name N] [--env K=V]... [--backoff N] [--dry-run -o yaml] IMAGE [-- CMD...]
                              submit a GPU Job to the cluster
  scav update                 replace this scav with the server's, if newer
  scav agent [flags]          run the agent (root)
  scav hook                   OCI hook, reads the container state on stdin
`

// Main runs one owner command and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return badUsage(stderr)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "join":
		return joinCmd(rest, stdout, stderr)
	case "leave":
		return leaveCmd(rest, stdout, stderr)
	case "login":
		return loginCmd(rest, stdout, stderr)
	case "token":
		return tokenCmd(rest, stdout, stderr)
	case "run":
		return runCmd(rest, stdout, stderr)
	case "update":
		return updateCmd(rest, stdout, stderr)
	case "status", "pause", "resume", "release":
		if len(rest) != 0 {
			return badUsage(stderr)
		}
	case "reclaim":
		// It always waits; --wait is the documented syntax.
		if len(rest) > 1 || len(rest) == 1 && rest[0] != "--wait" {
			return badUsage(stderr)
		}
	case "exec":
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return badUsage(stderr)
		}
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		return badUsage(stderr)
	}

	path := os.Getenv(EnvOwnerSocket)
	if path == "" {
		path = DefaultOwnerSocket
	}
	c, err := api.Dial(path)
	if err != nil {
		fmt.Fprintf(stderr, "scav: cannot reach the agent at %s: %v\n", path, err)
		return 1
	}

	switch cmd {
	case "exec":
		return execCmd(c, rest, stdout, stderr)
	case "reclaim":
		rep, err := c.Do(api.Request{Op: api.OpReclaim})
		if agentStopped(err) {
			fmt.Fprintln(stderr, agentStoppedMsg)
			return 1
		}
		if err != nil {
			fmt.Fprintf(stderr, "scav: %s: %v\n", api.OpReclaim, err)
			return 1
		}
		if !rep.OK {
			fmt.Fprintf(stderr, "reclaim failed: %s\n", rep.Error)
			return 1
		}
		fmt.Fprintf(stdout, "machine is yours (%s)\n", rep.Phases["total"])
		return 0
	case "status":
		rep, ok := do(c, api.OpStatus, stderr)
		if !ok || !replyOK(rep, stderr) {
			return 1
		}
		holds := "none"
		if len(rep.Holds) > 0 {
			holds = strings.Join(rep.Holds, ", ")
		}
		fmt.Fprintf(stdout, "phase: %s\nholds: %s\nin flight: %d\n", rep.Phase, holds, rep.Inflight)
		return 0
	}

	op, msg := api.OpPause, "paused"
	switch cmd {
	case "resume":
		op, msg = api.OpResume, "lending resumed"
	case "release":
		op, msg = api.OpRelease, "released"
	}
	rep, ok := do(c, op, stderr)
	if !ok || !replyOK(rep, stderr) {
		return 1
	}
	if cmd == "release" {
		if d, err := time.ParseDuration(rep.Cooldown); err == nil {
			msg += ", lending again in " + humanDuration(d)
		}
	}
	fmt.Fprintln(stdout, msg)
	return 0
}

// humanDuration says whole minutes and whole seconds in words, and anything
// else as Go does.
func humanDuration(d time.Duration) string {
	unit := func(n int64, word string) string {
		if n == 1 {
			return "1 " + word
		}
		return fmt.Sprintf("%d %ss", n, word)
	}
	switch {
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int64(d/time.Minute), "minute")
	case d > 0 && d < time.Minute && d%time.Second == 0:
		return unit(int64(d/time.Second), "second")
	}
	return d.String()
}

func badUsage(stderr io.Writer) int {
	fmt.Fprint(stderr, usage)
	return 2
}

func do(c *api.Client, op string, stderr io.Writer) (api.Reply, bool) {
	rep, err := c.Do(api.Request{Op: op})
	if err != nil {
		fmt.Fprintf(stderr, "scav: %s: %v\n", op, err)
		return rep, false
	}
	return rep, true
}

// agentStoppedMsg is what reclaim and exec say when the agent closed the
// connection before it answered. The agent may have died before it saved
// the owner hold, so whether the machine is held is for scav status to say.
const agentStoppedMsg = "reclaim failed: the agent stopped before answering, check scav status"

// agentStopped reports whether err means the agent closed the owner socket
// connection mid-request.
func agentStopped(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func replyOK(rep api.Reply, stderr io.Writer) bool {
	if !rep.OK {
		fmt.Fprintf(stderr, "scav: %s\n", rep.Error)
	}
	return rep.OK
}

// execCmd holds the machine for the life of argv. The session lasts as long
// as the connection, so if this process dies the agent ends it anyway.
func execCmd(c *api.Client, argv []string, stdout, stderr io.Writer) int {
	sess, rep, err := c.Exec(context.Background())
	if agentStopped(err) {
		fmt.Fprintln(stderr, agentStoppedMsg)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "scav: exec: %v\n", err)
		return 1
	}
	defer sess.Release()
	if !rep.OK {
		fmt.Fprintf(stderr, "reclaim failed: %s\n", rep.Error)
		return 1
	}
	fmt.Fprintf(stderr, "machine is yours (%s)\n", rep.Phases["total"])

	// A file is handed to the child as is, so it keeps its terminal. Any
	// other writer is shared with the restart warning, so lock it.
	if _, ok := stderr.(*os.File); !ok {
		stderr = &lockedWriter{w: stderr}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr

	// The terminal sends Ctrl-C to the child too. Catch the signals here
	// so the child can exit and the machine is released after it. Caught
	// signals reset to the default in the child, unlike ignored ones.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 127
	}
	// The session lives on the connection. If it ends while CMD runs, the
	// agent restarted: the owner hold it saved stays until release.
	exited, watched := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-sess.Done():
			fmt.Fprintln(stderr, "the agent restarted during the session, run scav release when you are done")
		case <-exited:
		}
	}()
	err = cmd.Wait()
	close(exited)
	<-watched
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 1
	}
	return exitCode(cmd.ProcessState)
}

// exitCode is the child's exit code, or 128 plus the signal that killed it.
func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

// lockedWriter serialises writes from the child's output copier and the
// restart warning.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
