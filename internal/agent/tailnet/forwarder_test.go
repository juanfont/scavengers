package tailnet

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

// echo starts a TCP echo server and returns its address.
func echo(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

// serve runs f on a loopback listener until the test ends and returns the
// listener's address.
func serve(t *testing.T, f *Forwarder) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return l.Addr().String()
}

func ping(t *testing.T, addr string) error {
	t.Helper()
	return pingWithin(t, addr, 5*time.Second)
}

func pingWithin(t *testing.T, addr string, within time.Duration) error {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(within))
	if _, err := c.Write([]byte("ping")); err != nil {
		return err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != "ping" {
		return errors.New("echo " + string(buf))
	}
	return nil
}

// TestForwarderRetriesEarlyUp is a node just up from saved state: the first
// dial hangs, the next fails, a later one works, and the connection is
// served.
func TestForwarderRetriesEarlyUp(t *testing.T) {
	up := echo(t)
	var mu sync.Mutex
	var attempts []string
	f := &Forwarder{
		Target:  "100.64.0.1:6443",
		Attempt: 100 * time.Millisecond,
		Total:   5 * time.Second,
		Pause:   10 * time.Millisecond,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			attempts = append(attempts, addr)
			n := len(attempts)
			mu.Unlock()
			switch n {
			case 1:
				<-ctx.Done()
				return nil, ctx.Err()
			case 2:
				return nil, errors.New("no route yet")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, up)
		},
	}
	if err := ping(t, serve(t, f)); err != nil {
		t.Fatalf("through the forwarder: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 3 {
		t.Fatalf("%d dials, want 3", len(attempts))
	}
	for _, a := range attempts {
		if a != "100.64.0.1:6443" {
			t.Fatalf("dialed %s", a)
		}
	}
}

// TestForwarderGivesUp checks a connection whose dials keep failing is
// closed once Total has passed.
func TestForwarderGivesUp(t *testing.T) {
	f := &Forwarder{
		Target:  "100.64.0.1:6443",
		Attempt: 50 * time.Millisecond,
		Total:   300 * time.Millisecond,
		Pause:   10 * time.Millisecond,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	addr := serve(t, f)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read = %v, want EOF", err)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 2*time.Second {
		t.Fatalf("gave up after %s, want about 300ms", d)
	}
}

// TestForwarderClosesOnStop checks stopping the forwarder closes the
// connections it carries.
func TestForwarderClosesOnStop(t *testing.T) {
	up := echo(t)
	f := &Forwarder{
		Target: "x:6443",
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, up)
		},
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx, l) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("x"))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after stop = %v, want EOF", err)
	}
}

// flakyListener fails Accept with errs, in order, before passing calls on.
type flakyListener struct {
	net.Listener
	mu     sync.Mutex
	errs   []error
	closed bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func (l *flakyListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return l.Listener.Close()
}

// TestForwarderRetriesTemporaryAccept checks running out of file
// descriptors does not stop the forwarder.
func TestForwarderRetriesTemporaryAccept(t *testing.T) {
	up := echo(t)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	emfile := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	l := &flakyListener{Listener: inner, errs: []error{emfile, emfile}}
	f := &Forwarder{
		Target: "x:6443",
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, up)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx, l) }()
	if err := ping(t, inner.Addr().String()); err != nil {
		t.Fatalf("after EMFILE: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

// TestForwarderClosesListenerOnFatalAccept checks a listener that fails for
// good is closed, so its port is free to listen on again.
func TestForwarderClosesListenerOnFatalAccept(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &flakyListener{Listener: inner, errs: []error{errors.New("listener broke")}}
	f := &Forwarder{Target: "x:6443", Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	}}
	if err := f.Serve(context.Background(), l); err == nil {
		t.Fatal("Serve returned nil on a broken listener")
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if !closed {
		t.Fatal("listener left open")
	}
}
