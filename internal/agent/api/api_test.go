package api

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
)

type fake struct {
	hook   func(ctx context.Context)
	mu     sync.Mutex
	active map[string]bool
	next   int
	ends   []string
	refuse bool
}

func newFake() *fake { return &fake{active: map[string]bool{}} }

func (f *fake) phase() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.active) > 0 {
		return "OwnerHeld"
	}
	return "Lending"
}
func (f *fake) Status() Reply  { return Reply{OK: true, Phase: f.phase()} }
func (f *fake) Pause() Reply   { return Reply{OK: true, Phase: "Paused"} }
func (f *fake) Resume() Reply  { return Reply{OK: true} }
func (f *fake) Release() Reply { return Reply{OK: true} }
func (f *fake) Reclaim(ctx context.Context) Reply {
	if f.hook != nil {
		f.hook(ctx)
	}
	return Reply{OK: true}
}
func (f *fake) BeginExec(ctx context.Context) (string, Reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	if f.hook != nil {
		f.mu.Unlock()
		f.hook(ctx)
		f.mu.Lock()
	}
	id := string(rune('a' + f.next))
	f.active[id] = true
	if f.refuse {
		return id, Reply{Error: "refused"}
	}
	return id, Reply{OK: true, Phase: "OwnerHeld"}
}
func (f *fake) EndExec(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.active, s)
	f.ends = append(f.ends, s)
}
func (f *fake) endCount() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.ends) }

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	d, err := os.MkdirTemp("", "scav")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	p := filepath.Join(d, "s")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	return l, p
}

func startOwner(t *testing.T, h OwnerHandler) *Client {
	l, p := listen(t)
	done := make(chan error, 1)
	go func() { done <- ServeOwner(l, h) }()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Errorf("ServeOwner returned %v", err)
		}
	})
	c, err := Dial(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func startHook(t *testing.T, admit func(gate.Admission) error) *Client {
	l, p := listen(t)
	done := make(chan error, 1)
	go func() { done <- ServeHook(l, admit) }()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Errorf("ServeHook returned %v", err)
		}
	})
	c, err := Dial(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestAdmitShutRefuses(t *testing.T) {
	var got gate.Admission
	c := startHook(t, func(a gate.Admission) error { got = a; return gate.ErrShut })
	rep, err := c.Do(Request{Op: "admit", ID: "c1", Namespace: "ns", Pod: "p", PodUID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || rep.Error != gate.ErrShut.Error() {
		t.Fatalf("rep = %+v", rep)
	}
	if got.ID != "c1" || got.Namespace != "ns" || got.Pod != "p" || got.PodUID != "u1" {
		t.Fatalf("admission = %+v", got)
	}
	c2 := startHook(t, func(gate.Admission) error { return nil })
	if rep, _ := c2.Do(Request{Op: "admit"}); !rep.OK {
		t.Fatalf("rep = %+v", rep)
	}
}

func TestHookUnknownOp(t *testing.T) {
	c := startHook(t, func(gate.Admission) error { return errors.New("x") })
	rep, err := c.Do(Request{Op: "status"})
	if err != nil || rep.OK || rep.Error != "unknown op" {
		t.Fatalf("rep = %+v err = %v", rep, err)
	}
}

func TestExecSessionEndsOnClose(t *testing.T) {
	f := newFake()
	c := startOwner(t, f)
	s, rep, err := c.Exec(context.Background())
	if err != nil || !rep.OK {
		t.Fatalf("rep = %+v err = %v", rep, err)
	}
	if st, _ := c.Do(Request{Op: "status"}); st.Phase != "OwnerHeld" {
		t.Fatalf("phase = %q", st.Phase)
	}
	if f.endCount() != 0 {
		t.Fatal("ended early")
	}
	select {
	case <-s.Done():
		t.Fatal("Done before release with the agent up")
	default:
	}
	s.Release()
	s.Release()
	eventually(t, func() bool { return f.endCount() == 1 })
	time.Sleep(50 * time.Millisecond)
	if f.endCount() != 1 {
		t.Fatalf("EndExec called %d times", f.endCount())
	}
	if st, _ := c.Do(Request{Op: "status"}); st.Phase != "Lending" {
		t.Fatalf("phase = %q", st.Phase)
	}
}

func TestTwoExecSessions(t *testing.T) {
	f := newFake()
	c := startOwner(t, f)
	r1, _, err := c.Exec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r2, _, err := c.Exec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r1.Release()
	eventually(t, func() bool { return f.endCount() == 1 })
	if st, _ := c.Do(Request{Op: "status"}); st.Phase != "OwnerHeld" {
		t.Fatalf("phase after first close = %q", st.Phase)
	}
	r2.Release()
	eventually(t, func() bool { return f.phase() == "Lending" })
}

func TestHookOpsRefusedOnOwnerSocket(t *testing.T) {
	c := startOwner(t, newFake())
	for _, op := range []string{"admit", "bogus"} {
		rep, err := c.Do(Request{Op: op})
		if err != nil || rep.OK || rep.Error != "unknown op" {
			t.Fatalf("%s: rep = %+v err = %v", op, rep, err)
		}
	}
}

func TestExecRefusedClosesAndEnds(t *testing.T) {
	f := newFake()
	f.refuse = true
	c := startOwner(t, f)
	s, rep, err := c.Exec(context.Background())
	if err != nil || rep.OK || s == nil || rep.Error != "refused" {
		t.Fatalf("rep = %+v err = %v", rep, err)
	}
	eventually(t, func() bool { return f.endCount() == 1 })
	time.Sleep(50 * time.Millisecond)
	if f.endCount() != 1 {
		t.Fatalf("EndExec called %d times", f.endCount())
	}
}

func TestReclaimSurvivesClientDisconnect(t *testing.T) {
	f := newFake()
	res := make(chan error, 1)
	f.hook = func(ctx context.Context) {
		time.Sleep(200 * time.Millisecond)
		res <- ctx.Err()
	}
	l, p := listen(t)
	go ServeOwner(l, f)
	t.Cleanup(func() { l.Close() })
	conn, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte(`{"op":"reclaim"}` + "\n"))
	time.Sleep(20 * time.Millisecond)
	conn.Close()
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("reclaim ctx cancelled: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reclaim did not finish")
	}
}

func TestExecDisconnectDuringBegin(t *testing.T) {
	f := newFake()
	res := make(chan error, 1)
	f.hook = func(ctx context.Context) {
		time.Sleep(200 * time.Millisecond)
		res <- ctx.Err()
	}
	l, p := listen(t)
	go ServeOwner(l, f)
	t.Cleanup(func() { l.Close() })
	conn, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte(`{"op":"exec"}` + "\n"))
	time.Sleep(20 * time.Millisecond)
	conn.Close()
	if err := <-res; err != nil {
		t.Fatalf("BeginExec ctx cancelled: %v", err)
	}
	eventually(t, func() bool { return f.endCount() == 1 })
	time.Sleep(50 * time.Millisecond)
	if f.endCount() != 1 {
		t.Fatalf("EndExec called %d times", f.endCount())
	}
}

func TestOversizedRequestLine(t *testing.T) {
	l, p := listen(t)
	go ServeOwner(l, newFake())
	t.Cleanup(func() { l.Close() })
	conn, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	go conn.Write([]byte(strings.Repeat("x", 200<<10)))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n > 0 && !strings.Contains(string(buf[:n]), "bad request") {
		t.Fatalf("reply = %q", buf[:n])
	}
}

func TestExecSessionDoneWhenAgentGoes(t *testing.T) {
	l, p := listen(t)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				conn.Write([]byte(`{"ok":true}` + "\n"))
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()
	c, err := Dial(p)
	if err != nil {
		t.Fatal(err)
	}
	s, rep, err := c.Exec(context.Background())
	if err != nil || !rep.OK {
		t.Fatalf("rep = %+v err = %v", rep, err)
	}
	select {
	case <-s.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("Done never closed after the agent closed the connection")
	}
	s.Release()
	s.Release()
}
