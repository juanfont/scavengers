package podns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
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
				q, err := readTCP(c)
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
	b, err := readTCP(c)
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
