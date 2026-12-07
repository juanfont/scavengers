// Package podns serves DNS to island pods. Pods cannot reach CoreDNS on the
// server, so the agent listens on the pod bridge gateway and forwards to the
// host's own resolvers. Kubelet is pointed at a resolv.conf naming the
// gateway.
package podns

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// ResolvConfPath is the resolv.conf kubelet hands to pods.
const ResolvConfPath = "/run/scav/resolv.conf"

// Port is the DNS port.
const Port = 53

const (
	tryTimeout  = 2 * time.Second
	maxMsg      = 65535
	maxInFlight = 256
	maxTCPConns = 64
	// maxQuery is the largest query accepted over TCP. Answers can be longer.
	maxQuery = 4096
)

// DefaultUpstreamFiles are read in order, the first that exists wins. The
// systemd file names the real servers, not the 127.0.0.53 stub.
var DefaultUpstreamFiles = []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"}

// Upstreams returns the nameservers of the first of paths that exists and
// names any, on port 53. With no paths it reads DefaultUpstreamFiles.
// Loopback servers are kept, the agent runs on the host.
func Upstreams(paths ...string) ([]netip.AddrPort, error) {
	if len(paths) == 0 {
		paths = DefaultUpstreamFiles
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ups, err := parseResolvConf(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if len(ups) > 0 {
			return ups, nil
		}
	}
	return nil, errors.New("no nameserver found in " + strings.Join(paths, ", "))
}

func parseResolvConf(r io.Reader) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, Port))
	}
	return out, sc.Err()
}

// WriteResolvConf writes a resolv.conf naming gateway, mode 0644, by temp
// file and rename. It makes the directory if needed.
func WriteResolvConf(path string, gateway netip.Addr) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".resolv.conf-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, werr := f.WriteString("nameserver " + gateway.String() + "\n")
	if werr == nil {
		werr = f.Chmod(0o644)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return os.Rename(tmp, path)
}

// Forwarder is a bound pair of UDP and TCP sockets.
type Forwarder struct {
	// Refresh, if set, returns the current upstreams. Serve calls it every
	// RefreshEvery (default 60 s) and after a query no upstream answered,
	// and keeps the old list when it fails or returns none.
	Refresh      func() ([]netip.AddrPort, error)
	RefreshEvery time.Duration

	addr netip.AddrPort
	udp  net.PacketConn
	tcp  net.Listener
}

// Listen binds UDP and TCP on addr. The bridge gateway only exists once the
// CNI makes cni0 with the first pod, so the sockets are bound free of the
// interface, which works before the address does.
func Listen(addr netip.AddrPort) (*Forwarder, error) {
	lc := net.ListenConfig{Control: freebind}
	ctx := context.Background()
	udp, err := lc.ListenPacket(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	tcp, err := lc.Listen(ctx, "tcp", addr.String())
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &Forwarder{addr: addr, udp: udp, tcp: tcp}, nil
}

// Close closes both sockets, which ends Serve.
func (f *Forwarder) Close() {
	f.udp.Close()
	f.tcp.Close()
}

// Serve listens on listen:53 and forwards until ctx ends.
func Serve(ctx context.Context, listen netip.Addr, upstreams []netip.AddrPort, log zerolog.Logger) error {
	f, err := Listen(netip.AddrPortFrom(listen, Port))
	if err != nil {
		return err
	}
	return f.Serve(ctx, upstreams, log)
}

// Serve forwards queries to upstreams in order, 2 s per try, until ctx ends.
// It closes the sockets. A server that is the forwarder's own address is
// skipped so a query never loops back.
func (f *Forwarder) Serve(ctx context.Context, upstreams []netip.AddrPort, log zerolog.Logger) error {
	defer f.udp.Close()
	defer f.tcp.Close()
	ups := WithoutAddr(upstreams, f.addr.Addr())
	if len(ups) == 0 {
		return errors.New("no upstream resolver")
	}
	// Whichever way a socket loop ends, the rest end with it.
	parent := ctx
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	s := &server{ups: ups, log: log, sem: make(chan struct{}, maxInFlight),
		conns: make(chan struct{}, maxTCPConns), kick: make(chan struct{}, 1)}
	var wg sync.WaitGroup
	if f.Refresh != nil {
		every := f.RefreshEvery
		if every <= 0 {
			every = time.Minute
		}
		wg.Go(func() { s.refresh(ctx, f.Refresh, f.addr.Addr(), every) })
	}
	wg.Go(func() { s.serveUDP(f.udp); stop() })
	wg.Go(func() { s.serveTCP(f.tcp); stop() })
	wg.Wait()
	if parent.Err() != nil {
		return nil
	}
	return errors.New("dns forwarder stopped")
}

type server struct {
	mu  sync.RWMutex
	ups []netip.AddrPort
	log zerolog.Logger
	// sem bounds queries in flight, conns bounds TCP connections.
	sem, conns chan struct{}
	// kick asks refresh to run now.
	kick chan struct{}
}

func (s *server) upstreams() []netip.AddrPort {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ups
}

// refresh swaps in new upstreams every interval and when kicked, at most
// once a second, without touching the sockets.
func (s *server) refresh(ctx context.Context, get func() ([]netip.AddrPort, error), self netip.Addr, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		ups, err := get()
		if err != nil {
			s.log.Warn().Err(err).Msg("reading the upstream resolvers failed, keeping the old ones")
			continue
		}
		if ups = WithoutAddr(ups, self); len(ups) == 0 {
			s.log.Warn().Msg("no upstream resolver found, keeping the old ones")
			continue
		}
		s.mu.Lock()
		s.ups = ups
		s.mu.Unlock()
	}
}

func (s *server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, maxMsg)
	var bo backoff
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(bo.next())
			continue
		}
		bo.reset()
		if n < 12 {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-s.sem }()
			if a := s.forward(q, "udp"); a != nil {
				pc.WriteTo(a, from)
			}
		}()
	}
}

func (s *server) serveTCP(l net.Listener) {
	var bo backoff
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of descriptors, most likely. Do not spin.
			time.Sleep(bo.next())
			continue
		}
		bo.reset()
		select {
		case s.conns <- struct{}{}:
			go s.tcpConn(c)
		default:
			c.Close()
		}
	}
}

func (s *server) tcpConn(c net.Conn) {
	defer func() { <-s.conns }()
	defer c.Close()
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		q, err := readTCP(c, maxQuery)
		if err != nil || len(q) < 12 {
			return
		}
		a := s.forward(q, "tcp")
		if a == nil {
			return
		}
		c.SetWriteDeadline(time.Now().Add(tryTimeout))
		if err := writeTCP(c, a); err != nil {
			return
		}
	}
}

// forward tries each upstream in order and returns the first answer with the
// query's ID, or nil.
func (s *server) forward(q []byte, network string) []byte {
	for _, u := range s.upstreams() {
		a, err := ask(u, network, q)
		if err == nil {
			return a
		}
		s.log.Debug().Err(err).Str("upstream", u.String()).Msg("dns upstream failed")
	}
	s.log.Warn().Msg("dns query unanswered by every upstream")
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return nil
}

func ask(u netip.AddrPort, network string, q []byte) ([]byte, error) {
	c, err := net.DialTimeout(network, u.String(), tryTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(tryTimeout))
	if network == "tcp" {
		if err := writeTCP(c, q); err != nil {
			return nil, err
		}
		a, err := readTCP(c, maxMsg)
		if err != nil {
			return nil, err
		}
		return checkID(q, a)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMsg)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// A packet with another ID is not our answer, keep waiting.
		if a, err := checkID(q, buf[:n]); err == nil {
			return append([]byte(nil), a...), nil
		}
	}
}

func checkID(q, a []byte) ([]byte, error) {
	if len(a) < 12 || a[0] != q[0] || a[1] != q[1] {
		return nil, errors.New("answer does not match the query")
	}
	return a, nil
}

func readTCP(r io.Reader, max int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n > max {
		return nil, errors.New("message too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeTCP(w io.Writer, b []byte) error {
	if len(b) > maxMsg {
		return errors.New("message too long")
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, len(b)+2), uint16(len(b)))
	_, err := w.Write(append(out, b...))
	return err
}

// WithoutAddr drops the servers at a, so a resolv.conf that names the
// forwarder's own address is never a loop.
func WithoutAddr(ups []netip.AddrPort, a netip.Addr) []netip.AddrPort {
	var out []netip.AddrPort
	for _, u := range ups {
		if u.Addr() != a {
			out = append(out, u)
		}
	}
	return out
}

// backoff is the wait after a failed accept or read, 100 ms doubling to 1 s.
type backoff struct{ d time.Duration }

func (b *backoff) next() time.Duration {
	switch {
	case b.d == 0:
		b.d = 100 * time.Millisecond
	case b.d < time.Second:
		b.d = min(2*b.d, time.Second)
	}
	return b.d
}

func (b *backoff) reset() { b.d = 0 }
