// Package tailnet puts the agent on Scav's tailnet with tsnet and forwards
// a local port to the API server over it. Everything runs in userspace: no
// interface, no routes, no firewall rules, so a Tailscale the machine
// already runs is left alone.
package tailnet

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// Forwarder defaults.
const (
	DefaultAttempt = 3 * time.Second
	DefaultTotal   = 30 * time.Second
	DefaultPause   = 250 * time.Millisecond
)

// Forwarder sends every connection it accepts to Target through Dial.
//
// A tsnet node just up from saved state can take seconds to reach its
// peers, and a dial issued then may hang for its whole context (see
// spike/hsembed/FINDINGS.md). So each dial gets Attempt, and failed dials
// are retried for up to Total before the connection is dropped.
type Forwarder struct {
	// Dial reaches Target, through the tailnet node.
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Target string
	// Attempt bounds one dial, default 3 s. Total bounds all the dials of
	// one connection, default 30 s. Pause is the wait after a failed dial,
	// default 250 ms.
	Attempt, Total, Pause time.Duration
	// Logf logs a connection given up on, at most once a minute. Default
	// log.Printf.
	Logf func(format string, args ...any)

	logOnce limiter
}

// Serve forwards connections from l until ctx ends, then closes l and every
// connection it carries, and returns nil once they are closed. A temporary
// Accept error is retried after 5 ms doubling to 1 s. Any other closes l
// and returns the error.
func (f *Forwarder) Serve(ctx context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// Out of file descriptors and the like: wait and try again, as
			// net/http does.
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() { //nolint:staticcheck // the check net/http makes
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				f.logf("tailnet: forwarder accept: %v, retrying in %s", err, delay)
				t := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					t.Stop()
					return nil
				case <-t.C:
				}
				continue
			}
			// For good: free the port so it can be listened on again.
			l.Close()
			return err
		}
		delay = 0
		wg.Go(func() { f.handle(ctx, c) })
	}
}

func (f *Forwarder) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	u, err := f.dial(ctx)
	if err != nil {
		if ctx.Err() == nil {
			f.logf("tailnet: giving up on a connection to %s: %v", f.Target, err)
		}
		return
	}
	defer u.Close()

	// Closing both ends ends both copies.
	stop := context.AfterFunc(ctx, func() {
		c.Close()
		u.Close()
	})
	defer stop()
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(u, c)
	go cp(c, u)
	<-done
	c.Close()
	u.Close()
	<-done
}

// dial tries Target with short attempts until one works or Total passes.
func (f *Forwarder) dial(ctx context.Context) (net.Conn, error) {
	attempt, total, pause := f.Attempt, f.Total, f.Pause
	if attempt <= 0 {
		attempt = DefaultAttempt
	}
	if total <= 0 {
		total = DefaultTotal
	}
	if pause <= 0 {
		pause = DefaultPause
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	var last error
	for {
		actx, acancel := context.WithTimeout(ctx, attempt)
		u, err := f.Dial(actx, "tcp", f.Target)
		acancel()
		if err == nil {
			return u, nil
		}
		last = err
		t := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, errors.Join(ctx.Err(), last)
		case <-t.C:
		}
	}
}

func (f *Forwarder) logf(format string, args ...any) {
	if !f.logOnce.allow(time.Now()) {
		return
	}
	if f.Logf != nil {
		f.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// limiter allows one event a minute.
type limiter struct {
	mu   sync.Mutex
	last time.Time
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < time.Minute {
		return false
	}
	l.last = now
	return true
}
