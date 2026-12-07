package podns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUpstreamsPrefersFirstFile(t *testing.T) {
	d := t.TempDir()
	sys := write(t, d, "sys", "# c\nsearch lan\nnameserver 192.0.2.1\nnameserver 2001:db8::1\noptions edns0\n")
	etc := write(t, d, "etc", "nameserver 127.0.0.53\n")
	got, err := Upstreams(filepath.Join(d, "missing"), sys, etc)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("[2001:db8::1]:53")}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestUpstreamsKeepsHostLoopback(t *testing.T) {
	d := t.TempDir()
	etc := write(t, d, "etc", "nameserver 127.0.0.53\n")
	got, err := Upstreams(filepath.Join(d, "missing"), etc)
	if err != nil || len(got) != 1 || got[0].String() != "127.0.0.53:53" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestUpstreamsNone(t *testing.T) {
	d := t.TempDir()
	if _, err := Upstreams(write(t, d, "a", "search x\n"), filepath.Join(d, "missing")); err == nil {
		t.Fatal("want an error")
	}
}

func TestWriteResolvConf(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run", "resolv.conf")
	gw := netip.MustParseAddr("10.42.7.1")
	for range 2 {
		if err := WriteResolvConf(p, gw); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if string(b) != "nameserver 10.42.7.1\n" {
		t.Fatalf("content %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".resolv.conf-*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
}

// fakeUpstream answers every query with the query plus a marker byte, over
// UDP and TCP on one port. silent makes it drop queries.
func fakeUpstream(t *testing.T, silent bool) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if !silent {
				pc.WriteTo(append(append([]byte(nil), b[:n]...), 0xAA), from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCP(c, maxMsg)
				if err != nil || silent {
					return
				}
				writeTCP(c, append(q, 0xBB))
			}()
		}
	}()
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
}

func itoa(n int) string { return strconv.Itoa(n) }

func start(t *testing.T, ups ...netip.AddrPort) netip.AddrPort {
	t.Helper()
	return startWith(t, nil, ups...)
}

// startWith is start with a hook to set the forwarder up before it serves.
func startWith(t *testing.T, setup func(*Forwarder), ups ...netip.AddrPort) netip.AddrPort {
	t.Helper()
	// Port 0 would give UDP and TCP different ports, so find one free port
	// and try it.
	var f *Forwarder
	var addr netip.AddrPort
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), uint16(port))
		if f, err = Listen(addr); err == nil {
			break
		}
		f = nil
	}
	if f == nil {
		t.Fatal("no free port")
	}
	if setup != nil {
		setup(f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx, ups, zerolog.Nop()) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return addr
}

func query() []byte {
	// ID 0x1234, flags, one question, then a name.
	return []byte{0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
}

func udpAsk(t *testing.T, to netip.AddrPort) []byte {
	t.Helper()
	c, err := net.Dial("udp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(query())
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil {
		t.Fatalf("udp: %v", err)
	}
	return b[:n]
}

func tcpAsk(t *testing.T, to netip.AddrPort) []byte {
	t.Helper()
	c, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	writeTCP(c, query())
	b, err := readTCP(c, maxMsg)
	if err != nil {
		t.Fatalf("tcp: %v", err)
	}
	return b
}

func TestListenFreeBindsAnAddressNoInterfaceHas(t *testing.T) {
	f, err := Listen(netip.MustParseAddrPort("198.51.100.7:0"))
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	f.udp.Close()
	f.tcp.Close()
}

func TestServeUDPAndTCP(t *testing.T) {
	up := fakeUpstream(t, false)
	addr := start(t, up)
	if a := udpAsk(t, addr); len(a) != len(query())+1 || a[0] != 0x12 || a[len(a)-1] != 0xAA {
		t.Fatalf("udp answer %x", a)
	}
	if a := tcpAsk(t, addr); len(a) != len(query())+1 || a[0] != 0x12 || a[len(a)-1] != 0xBB {
		t.Fatalf("tcp answer %x", a)
	}
}

func TestServeFallsThroughToSecondUpstream(t *testing.T) {
	dead := fakeUpstream(t, true)
	live := fakeUpstream(t, false)
	addr := start(t, dead, live)
	if a := udpAsk(t, addr); a[len(a)-1] != 0xAA {
		t.Fatalf("udp answer %x", a)
	}
	if a := tcpAsk(t, addr); a[len(a)-1] != 0xBB {
		t.Fatalf("tcp answer %x", a)
	}
}

func TestServeNeedsAnUpstream(t *testing.T) {
	f, err := Listen(netip.MustParseAddrPort("198.51.100.9:0"))
	if err != nil {
		t.Fatal(err)
	}
	self := f.addr
	if err := f.Serve(context.Background(), []netip.AddrPort{self}, zerolog.Nop()); err == nil {
		t.Fatal("want an error when the only upstream is the forwarder")
	}
}

func TestTCPConnectionsAreBounded(t *testing.T) {
	up := fakeUpstream(t, false)
	addr := start(t, up)
	before := runtime.NumGoroutine()
	var conns []net.Conn
	for range 4 * maxTCPConns {
		c, err := net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(300 * time.Millisecond)
	if n := runtime.NumGoroutine() - before; n > maxTCPConns+32 {
		t.Errorf("%d goroutines for %d connections, cap %d", n, len(conns), maxTCPConns)
	}
	// Past the cap the forwarder closes new connections at once.
	closed := 0
	for _, c := range conns[maxTCPConns:] {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF || errors.Is(err, syscall.ECONNRESET) {
			closed++
		}
	}
	if closed < 3*maxTCPConns-maxTCPConns/2 {
		t.Errorf("%d of %d extra connections were closed", closed, 3*maxTCPConns)
	}
	for _, c := range conns {
		c.Close()
	}
	// The slots free up and both transports answer again.
	var a []byte
	eventually(t, "a TCP answer after the flood", func() bool {
		c, err := net.Dial("tcp", addr.String())
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		if writeTCP(c, query()) != nil {
			return false
		}
		a, err = readTCP(c, maxMsg)
		return err == nil
	})
	if a[len(a)-1] != 0xBB {
		t.Fatalf("tcp answer %x", a)
	}
	if a := udpAsk(t, addr); a[len(a)-1] != 0xAA {
		t.Fatalf("udp answer %x", a)
	}
}

func TestTCPOversizedQueryClosed(t *testing.T) {
	up := fakeUpstream(t, false)
	addr := start(t, up)
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Declares 60000 bytes and sends none of them.
	c.Write([]byte{0xEA, 0x60})
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection stayed open for an oversized query: %v", err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestUpstreamsAreRefreshed(t *testing.T) {
	dead := fakeUpstream(t, true)
	live := fakeUpstream(t, false)
	var mu sync.Mutex
	cur := []netip.AddrPort{dead}
	addr := startWith(t, func(f *Forwarder) {
		f.RefreshEvery = 50 * time.Millisecond
		f.Refresh = func() ([]netip.AddrPort, error) {
			mu.Lock()
			defer mu.Unlock()
			return cur, nil
		}
	}, dead)
	mu.Lock()
	cur = []netip.AddrPort{live}
	mu.Unlock()
	eventually(t, "the new upstream", func() bool {
		c, err := net.Dial("udp", addr.String())
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		c.Write(query())
		_, err = c.Read(make([]byte, 512))
		return err == nil
	})
}

func TestWithoutAddr(t *testing.T) {
	gw := netip.MustParseAddr("10.40.1.1")
	in := []netip.AddrPort{netip.AddrPortFrom(gw, 53), netip.MustParseAddrPort("192.0.2.1:53")}
	got := WithoutAddr(in, gw)
	if len(got) != 1 || got[0] != in[1] {
		t.Fatalf("got %v", got)
	}
}

func TestBackoff(t *testing.T) {
	var b backoff
	var got []time.Duration
	for range 6 {
		got = append(got, b.next())
	}
	want := []time.Duration{100, 200, 400, 800, 1000, 1000}
	for i := range want {
		if got[i] != want[i]*time.Millisecond {
			t.Fatalf("steps %v", got)
		}
	}
	b.reset()
	if d := b.next(); d != 100*time.Millisecond {
		t.Fatalf("after reset %v", d)
	}
}
