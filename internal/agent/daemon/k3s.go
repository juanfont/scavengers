package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	goruntime "runtime"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/extract"
)

// carried extracts the scav-hook this build carries, and its k3s unless K3s
// is set, then checks the hook the base spec runs is there. Extracting checks
// the hash of a file already there. A base spec that runs another version's
// carried hook is pointed at this one's. Any error means k3s must not start.
// Once K3s is set it is not changed again.
func (c *Config) carried() error {
	if c.HookFile != nil {
		own, err := extract.Install(c.BinDir, *c.HookFile)
		if err != nil {
			return fmt.Errorf("scav-hook: %w, refusing to start k3s", err)
		}
		hook, err := join.SpecHook(c.BaseSpec)
		if err != nil {
			return fmt.Errorf("base spec: %w, refusing to start k3s", err)
		}
		if hook != own && c.carriedHook(hook) {
			if err := join.SetSpecHook(c.BaseSpec, own); err != nil {
				return fmt.Errorf("base spec runs %s, pointing it at %s: %w, refusing to start k3s", hook, own, err)
			}
			log.Printf("base spec ran %s, now this version's %s", hook, own)
		}
	}
	if c.K3s == "" {
		p, err := extract.Install(c.BinDir, *c.K3sFile)
		if err != nil {
			return fmt.Errorf("k3s: %w, refusing to start k3s", err)
		}
		c.K3s = p
	}
	hook, err := join.SpecHook(c.BaseSpec)
	if err != nil {
		return fmt.Errorf("base spec: %w, refusing to start k3s", err)
	}
	if info, err := os.Stat(hook); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("hook %s missing, refusing to start k3s", hook)
	}
	return nil
}

// checkCarried runs carried on c and holds the machine while it fails, so
// the machine never lends while k3s cannot start. Success clears the hook
// hold and no other. failing says whether the last check failed, so each
// failure is logged once.
func (d *daemon) checkCarried(c *Config, failing bool) error {
	err := c.carried()
	if err != nil {
		if !failing {
			log.Printf("%v, holding the machine, checking again every %s", err, c.DNATInterval)
		}
		if !d.held(state.Hook) {
			if herr := d.m.SetHold(state.Hook, err.Error()); herr != nil {
				log.Printf("hook: hold: %v", herr)
			}
		}
		return err
	}
	if failing {
		log.Printf("hook in place, k3s %s", c.K3s)
	}
	if d.held(state.Hook) {
		if err := d.m.ClearHold(state.Hook); err != nil {
			log.Printf("hook: clear hold: %v", err)
			return err
		}
		log.Printf("hook: hold cleared")
	}
	return nil
}

// k3s agent supervision defaults.
const (
	k3sBackoffMin = time.Second
	k3sBackoffMax = 30 * time.Second
	k3sResetAfter = 2 * time.Minute
	k3sGrace      = 10 * time.Second
)

// supervisor runs a child, here the k3s agent, and starts it again when it
// exits: after min, doubling up to max, back to min once a run lasted
// resetAfter. When ctx ends it sends SIGTERM, and SIGKILL after grace.
// The child's output goes to logf, a line at a time, after "k3s: ".
type supervisor struct {
	// cmd makes the command for one run. Its Stdout, Stderr and
	// SysProcAttr are set by the supervisor.
	cmd                         func(ctx context.Context) *exec.Cmd
	min, max, resetAfter, grace time.Duration
	logf                        func(format string, args ...any)
}

func (s *supervisor) run(ctx context.Context) {
	wait := s.min
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := s.once(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) >= s.resetAfter {
			wait = s.min
		}
		s.logf("k3s agent exited: %v, starting it again in %s", err, wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(2*wait, s.max)
	}
}

// once runs the child until it exits, or until ctx ends and it is stopped.
func (s *supervisor) once(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The child gets SIGTERM if the agent dies. That signal follows the
	// thread that started the child, so the thread stays put until it exits.
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()

	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := s.cmd(ctx)
	cmd.Stdout, cmd.Stderr = w, w
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	err = cmd.Start()
	w.Close()
	if err != nil {
		r.Close()
		return err
	}
	// The reader ends when every holder of the pipe has closed it, which may
	// be after the child, so Wait does not wait for it.
	go s.copyLog(r)

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		return err
	case <-ctx.Done():
	}
	s.logf("k3s agent: stopping")
	cmd.Process.Signal(syscall.SIGTERM)
	t := time.NewTimer(s.grace)
	defer t.Stop()
	select {
	case err := <-exited:
		return err
	case <-t.C:
	}
	s.logf("k3s agent: still running after %s, killing it", s.grace)
	cmd.Process.Kill()
	return <-exited
}

// copyLog logs each line from r after "k3s: ".
func (s *supervisor) copyLog(r io.ReadCloser) {
	defer r.Close()
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				line = line[:len(line)-1]
			}
			s.logf("k3s: %s", line)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return
		}
	}
}
