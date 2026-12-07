package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/api"
	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/podns"
	"github.com/juanfont/scavengers/internal/agent/reclaim"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/agent/tailnet"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// fakeNode stands in for the tsnet node: it dials up, an echo server, for
// every address, and records what it dialed.
type fakeNode struct {
	cfg    tailnet.Config
	up     string
	mu     sync.Mutex
	dialed []string
	closed bool
}

func (n *fakeNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	n.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, n.up)
}

func (n *fakeNode) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	return nil
}

// nodes replaces startNode for the test and returns the nodes started.
func nodes(t *testing.T) func() []*fakeNode {
	t.Helper()
	up := echoServer(t)
	var mu sync.Mutex
	var started []*fakeNode
	old := startNode
	startNode = func(_ context.Context, c tailnet.Config) node {
		mu.Lock()
		defer mu.Unlock()
		n := &fakeNode{cfg: c, up: up}
		started = append(started, n)
		return n
	}
	t.Cleanup(func() { startNode = old })
	return func() []*fakeNode {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(started)
	}
}

func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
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

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	return l.Addr().String()
}

// joined sets the fixture up as a joined machine: join.json next to the
// state, a fake iptables, a k3s that records its arguments in a file and
// runs until SIGTERM, and a free forwarder port. It returns the fake
// iptables and the k3s record file.
func (f *fixture) joined() (*dnat.Fake, string) {
	f.t.Helper()
	dir := filepath.Dir(f.cfg.StatePath)
	must(f.t, os.MkdirAll(dir, 0o700))
	st := join.State{
		EnrolResponse: joinproto.EnrolResponse{
			MachineID: "m1", NodeName: "scav-m1-1", PodCIDR: "10.40.1.0/24",
			TailnetKey: "tskey-1", ServerTailnetIP: "100.64.0.1", K3sToken: "K10tok",
			APIAddress: joinproto.APIAddress, ControlURL: "https://hs.example.com",
			PodMaxPIDs: 4096, Reserve: joinproto.Reserve{CPU: "2", Memory: "4Gi"},
		},
		ServerURL: "https://scav.example.com",
	}
	must(f.t, st.Save(filepath.Join(dir, "join.json")))
	hook := filepath.Join(f.t.TempDir(), "scav-hook")
	must(f.t, os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755))
	f.cfg.BaseSpec = writeSpec(f.t, hook)
	record := filepath.Join(f.t.TempDir(), "k3s-record")
	f.cfg.K3s = script(f.t, `echo "$@" >> `+record+`
trap 'echo term >> `+record+`; exit 0' TERM
while :; do sleep 0.05; done`)
	ipt := dnat.NewFake()
	f.cfg.Iptables = ipt
	f.cfg.PodFW = podfw.NewFake()
	f.cfg.ForwardAddr = freeAddr(f.t)
	// Kubelet's resolv.conf and the forwarder stay out of /run and port 53.
	f.cfg.ResolvConf = filepath.Join(f.t.TempDir(), "resolv.conf")
	_, port, _ := net.SplitHostPort(freeAddr(f.t))
	f.cfg.PodNSPort, _ = strconv.Atoi(port)
	up := filepath.Join(f.t.TempDir(), "upstream")
	must(f.t, os.WriteFile(up, []byte("nameserver 192.0.2.53\n"), 0o644))
	f.cfg.UpstreamFiles = []string{up}
	f.cfg.DNATInterval = 50 * time.Millisecond
	return ipt, record
}

// writeSpec writes a base spec that runs hook, and returns its path.
func writeSpec(t *testing.T, hook string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ociVersion": "1.2.1", "hooks": map[string]any{
		"createRuntime": []any{map[string]any{"path": hook, "args": []string{filepath.Base(hook)}, "timeout": 10}},
	}})
	must(t, err)
	p := filepath.Join(t.TempDir(), "base-spec.json")
	must(t, os.WriteFile(p, b, 0o644))
	return p
}

// run starts the agent and waits for its owner socket. stop ends it and
// returns Run's error.
func (f *fixture) run() (stop func() error) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f.cfg) }()
	stopped := false
	var err error
	stop = func() error {
		if stopped {
			return err
		}
		stopped = true
		cancel()
		select {
		case err = <-done:
		case <-time.After(15 * time.Second):
			err = errors.New("Run did not return")
		}
		return err
	}
	f.t.Cleanup(func() { stop() })
	eventually(f.t, "the owner socket", func() bool {
		c, err := net.Dial("unix", f.cfg.OwnerSocket)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return stop
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestNoJoinNoTailnet checks an agent without join.json starts no tailnet
// node, touches no iptables rule, runs no k3s and opens no forwarder port.
func TestNoJoinNoTailnet(t *testing.T) {
	started := nodes(t)
	f := newFixture(t)
	ipt := dnat.NewFake()
	f.cfg.Iptables = ipt
	record := filepath.Join(t.TempDir(), "k3s-record")
	f.cfg.K3s = script(t, `echo "$@" >> `+record)
	f.cfg.ForwardAddr = freeAddr(t)
	f.cfg.DNATInterval = 20 * time.Millisecond
	f.start()
	f.waitPhase(state.Lending)
	time.Sleep(200 * time.Millisecond)

	if n := len(started()); n != 0 {
		t.Errorf("%d tailnet nodes started", n)
	}
	if c := ipt.Calls(); len(c) != 0 {
		t.Errorf("iptables called: %q", c)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Errorf("k3s ran: %v", err)
	}
	if c, err := net.Dial("tcp", f.cfg.ForwardAddr); err == nil {
		c.Close()
		t.Errorf("forwarder listening on %s", f.cfg.ForwardAddr)
	}
}

// TestDNATInstalledAndRechecked runs a joined agent: the node starts with
// join.json's settings, the forwarder carries a connection to the server's
// tailnet address, the DNAT rule goes in and comes back when removed, k3s
// starts with its config, and shutdown stops k3s and removes the rule.
func TestDNATInstalledAndRechecked(t *testing.T) {
	started := nodes(t)
	f := newFixture(t)
	ipt, record := f.joined()
	stop := f.run()
	f.waitPhase(state.Lending)

	eventually(t, "the DNAT rule", ipt.Present)
	ns := started()
	if len(ns) != 1 {
		t.Fatalf("%d nodes started, want 1", len(ns))
	}
	want := tailnet.Config{
		Dir:        filepath.Join(filepath.Dir(f.cfg.StatePath), "tailnet"),
		Hostname:   "scav-m1-1",
		ControlURL: "https://hs.example.com",
		AuthKey:    "tskey-1",
	}
	if c := ns[0].cfg; c.Dir != want.Dir || c.Hostname != want.Hostname || c.ControlURL != want.ControlURL || c.AuthKey != want.AuthKey || c.Port != 0 {
		t.Fatalf("node config %+v, want %+v", c, want)
	}

	// The forwarder reaches the server's tailnet address.
	c, err := net.Dial("tcp", f.cfg.ForwardAddr)
	must(t, err)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("through the forwarder: %q %v", buf, err)
	}
	c.Close()
	ns[0].mu.Lock()
	dialed := slices.Clone(ns[0].dialed)
	ns[0].mu.Unlock()
	if !slices.Equal(dialed, []string{"100.64.0.1:6443"}) {
		t.Fatalf("dialed %v", dialed)
	}

	k3sConfig := filepath.Join(filepath.Dir(f.cfg.StatePath), "k3s-agent.yaml")
	eventually(t, "k3s to start", func() bool {
		b, _ := os.ReadFile(record)
		return strings.Contains(string(b), "agent --config "+k3sConfig)
	})

	// Someone flushes the rule: it comes back.
	ipt.Flush()
	eventually(t, "the DNAT rule to come back", ipt.Present)
	if n := ipt.Count(); n != 1 {
		t.Fatalf("%d rules, want 1", n)
	}

	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if ipt.Present() {
		t.Error("DNAT rule left after shutdown")
	}
	if b, _ := os.ReadFile(record); !strings.Contains(string(b), "term") {
		t.Errorf("k3s not sent SIGTERM: %q", b)
	}
	ns[0].mu.Lock()
	closed := ns[0].closed
	ns[0].mu.Unlock()
	if !closed {
		t.Error("tailnet node not closed")
	}
}

// TestDNATRuleNotOursStays checks a rule already in place when the agent
// started, left by a crash, is used and left on shutdown.
func TestDNATRuleNotOursStays(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	ipt, record := f.joined()
	ipt.Insert()
	stop := f.run()
	eventually(t, "k3s to start", func() bool {
		b, _ := os.ReadFile(record)
		return strings.Contains(string(b), "agent")
	})
	time.Sleep(150 * time.Millisecond)
	for _, c := range ipt.Calls() {
		if strings.Contains(c, " -I ") {
			t.Fatalf("inserted a rule already there: %q", c)
		}
	}
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !ipt.Present() {
		t.Error("removed a rule the agent did not insert")
	}
}

// TestJoinedFailuresLeaveGateAlone checks the gate and reclaim work as
// before when everything a joined machine adds fails: iptables errors, the
// forwarder port is taken and k3s is missing.
func TestJoinedFailuresLeaveGateAlone(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	ipt, _ := f.joined()
	ipt.SetErr(errors.New("iptables broke"))
	f.cfg.K3s = filepath.Join(t.TempDir(), "no-k3s")
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer taken.Close()
	f.cfg.ForwardAddr = taken.Addr().String()

	f.rt.add(tenantID)
	f.start()
	f.waitPhase(state.Lending)
	rep := f.do(api.OpReclaim)
	if !rep.OK {
		t.Fatalf("reclaim = %+v", rep)
	}
	if !slices.Contains(f.rt.stopped(), tenantID) {
		t.Fatal("tenant not stopped by reclaim")
	}
	f.waitPhase(state.OwnerHeld)
}

// TestCorruptJoinStateLeavesGateAlone checks an unreadable join.json starts
// nothing joined and the agent runs as before.
func TestCorruptJoinStateLeavesGateAlone(t *testing.T) {
	started := nodes(t)
	f := newFixture(t)
	ipt, _ := f.joined()
	must(t, os.WriteFile(filepath.Join(filepath.Dir(f.cfg.StatePath), "join.json"), []byte("{"), 0o600))
	f.start()
	f.waitPhase(state.Lending)
	time.Sleep(150 * time.Millisecond)
	if len(started()) != 0 || len(ipt.Calls()) != 0 {
		t.Fatalf("joined parts started from a corrupt join.json")
	}
}

// TestJoinedDefaults checks the joined paths default to where scav join
// writes them, and k3s to the same binary join checked.
func TestJoinedDefaults(t *testing.T) {
	c := Config{StatePath: "/var/lib/scav/state.json"}.withDefaults()
	if c.JoinPath != join.StatePath || c.TailnetDir != join.TailnetDir || c.K3sConfig != join.K3sConfigPath || c.K3s != join.DefaultK3s ||
		c.BaseSpec != join.BaseSpecPath || c.BinDir != join.BinDir {
		t.Fatalf("defaults %q %q %q %q %q %q", c.JoinPath, c.TailnetDir, c.K3sConfig, c.K3s, c.BaseSpec, c.BinDir)
	}
	// A build that carries k3s runs that one unless told otherwise.
	c = Config{StatePath: "/var/lib/scav/state.json", K3sFile: &bundle.File{}}.withDefaults()
	if c.K3s != "" {
		t.Fatalf("k3s default %q with a carried k3s", c.K3s)
	}
}

// brokenOnce fails its first Accept for good.
type brokenOnce struct {
	net.Listener
	once sync.Once
}

func (l *brokenOnce) Accept() (net.Conn, error) {
	var broke bool
	l.once.Do(func() { broke = true })
	if broke {
		return nil, errors.New("listener broke")
	}
	return l.Listener.Accept()
}

// TestForwarderListensAgainAfterFailure checks a forwarder whose listener
// failed for good listens again at the next check.
func TestForwarderListensAgainAfterFailure(t *testing.T) {
	nodes(t)
	var calls atomic.Int32
	old := listenTCP
	listenTCP = func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, addr)
		if err != nil || calls.Add(1) > 1 {
			return l, err
		}
		return &brokenOnce{Listener: l}, nil
	}
	t.Cleanup(func() { listenTCP = old })
	f := newFixture(t)
	f.joined()
	f.run()
	eventually(t, "the forwarder to work again", func() bool {
		c, err := net.Dial("tcp", f.cfg.ForwardAddr)
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte("ping"))
		buf := make([]byte, 4)
		_, err = io.ReadFull(c, buf)
		return err == nil && string(buf) == "ping"
	})
	if calls.Load() < 2 {
		t.Fatalf("listened %d times, want 2", calls.Load())
	}
}

// answerServer answers every report with its current answer, or fails
// while err is set.
type answerServer struct {
	mu  sync.Mutex
	ans joinproto.ReportAnswer
	err error
	// last is the last report posted.
	last joinproto.Report
}

func (s *answerServer) lastHolds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Holds
}

func (s *answerServer) set(ans joinproto.ReportAnswer, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ans, s.err = ans, err
}

func (s *answerServer) post(_ context.Context, body []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rep joinproto.Report
	if err := json.Unmarshal(body, &rep); err == nil {
		s.last = rep
	}
	if s.err != nil {
		return nil, s.err
	}
	return json.Marshal(s.ans)
}

// joinedWith sets up a joined machine that reports to srv every 20 ms.
func joinedWith(t *testing.T, srv *answerServer) *fixture {
	t.Helper()
	f := newFixture(t)
	nodes(t)
	f.joined()
	writeIdentity(t, f)
	usePost(t, srv.post)
	f.cfg.ReportInterval = 20 * time.Millisecond
	return f
}

func (f *fixture) loadState() state.State {
	f.t.Helper()
	st, err := state.Load(f.cfg.StatePath)
	must(f.t, err)
	return st
}

func (f *fixture) waitHolds(want ...string) {
	f.t.Helper()
	slices.Sort(want)
	eventually(f.t, "holds "+strings.Join(want, ","), func() bool {
		got := f.do(api.OpStatus).Holds
		return slices.Equal(got, want) || (len(got) == 0 && len(want) == 0)
	})
}

const otherID = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func TestAdminHoldFromAnswer(t *testing.T) {
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f := joinedWith(t, srv)
	var adminOnDisk atomic.Bool
	reclaimed := make(chan struct{}, 4)
	afterReclaim = func(reclaim.Result) {
		if st, err := state.Load(f.cfg.StatePath); err == nil {
			_, ok := st.Holds[state.Admin]
			adminOnDisk.Store(ok)
		}
		reclaimed <- struct{}{}
	}
	t.Cleanup(func() { afterReclaim = nil })
	f.rt.add(tenantID)
	f.run()
	f.waitPhase(state.Lending)

	srv.set(joinproto.ReportAnswer{AdminHold: true, AdminNote: "maintenance", LivePods: []string{}}, nil)
	select {
	case <-reclaimed:
	case <-time.After(5 * time.Second):
		t.Fatal("admin hold did not reclaim")
	}
	if !adminOnDisk.Load() {
		t.Fatal("admin hold not on disk when the reclaim ran")
	}
	if !slices.Contains(f.rt.stopped(), tenantID) {
		t.Fatal("tenant not stopped")
	}
	if h := f.loadState().Holds[state.Admin]; h.Note != "maintenance" {
		t.Fatalf("admin note = %q", h.Note)
	}
	f.waitHolds("admin")

	// A later answer clears Admin and nothing else.
	if rep := f.do(api.OpPause); !rep.OK {
		t.Fatalf("pause: %+v", rep)
	}
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f.waitHolds("pause")
	st := f.loadState()
	if _, ok := st.Holds[state.Admin]; ok {
		t.Fatal("admin hold still on disk")
	}
	if _, ok := st.Holds[state.Pause]; !ok {
		t.Fatal("pause dropped")
	}
	f.waitPhase(state.Quarantined)
}

// silentFixture is a joined machine whose server is down, on a test clock,
// with the reaper and every other loop running as usual.
func silentFixture(t *testing.T) (*fixture, *answerServer, *testClock) {
	t.Helper()
	srv := &answerServer{}
	srv.set(joinproto.ReportAnswer{}, errors.New("down"))
	clock := &testClock{now: time.Unix(1_000_000, 0)}
	f := joinedWith(t, srv)
	f.cfg.Clock = clock.Now
	f.cfg.UnreconciledAfter = 5 * time.Minute
	return f, srv, clock
}

// TestSilenceKillsNothing is the control plane down rule: a long silence
// from the server sets NeedsReconcile and nothing else. No tenant is
// stopped, the phase stays lending and the gate open.
func TestSilenceKillsNothing(t *testing.T) {
	f, srv, clock := silentFixture(t)
	f.rt.add(tenantID)
	f.rt.uids[tenantID] = "uid-live"
	f.run()
	// No exchange on disk: the start is the reference.
	f.waitPhase(state.Lending)
	clock.Add(4 * time.Minute)
	time.Sleep(200 * time.Millisecond)
	if f.loadState().NeedsReconcile {
		t.Fatal("marked 4 min after start")
	}
	clock.Add(time.Hour)
	eventually(t, "NeedsReconcile on disk", func() bool { return f.loadState().NeedsReconcile })
	eventually(t, "unreconciled-work in the report", func() bool {
		return slices.Contains(srv.lastHolds(), string(state.UnreconciledWork))
	})
	// Several reaper rounds.
	time.Sleep(500 * time.Millisecond)
	if got := f.rt.stopped(); len(got) != 0 {
		t.Fatalf("stopped %v during silence", got)
	}
	f.waitHolds()
	f.waitPhase(state.Lending)
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	if rep, err := hc.Do(api.Request{Op: api.OpAdmit, ID: "c1", Namespace: "team", Pod: "p"}); err != nil || !rep.OK {
		t.Fatalf("hook refused during silence: %+v, %v", rep, err)
	}

	// An answer without the live pods leaves the flag and kills nothing.
	srv.set(joinproto.ReportAnswer{}, nil)
	eventually(t, "an exchange", func() bool {
		return f.loadState().LastExchange.Equal(clock.Now())
	})
	time.Sleep(200 * time.Millisecond)
	if !f.loadState().NeedsReconcile {
		t.Fatal("flag cleared without the live pods")
	}

	// One with them reconciles, and the live tenant stays.
	srv.set(joinproto.ReportAnswer{LivePods: []string{"uid-live"}}, nil)
	eventually(t, "the flag cleared", func() bool { return !f.loadState().NeedsReconcile })
	eventually(t, "unreconciled-work gone from the report", func() bool {
		return !slices.Contains(srv.lastHolds(), string(state.UnreconciledWork))
	})
	if got := f.rt.stopped(); len(got) != 0 {
		t.Fatalf("stopped %v, want none", got)
	}
	f.waitPhase(state.Lending)
}

// TestStaleExchangeAtStartKillsNothing checks a start long after the last
// exchange on disk marks NeedsReconcile and still lends, without killing
// the running tenant.
func TestStaleExchangeAtStartKillsNothing(t *testing.T) {
	f, _, clock := silentFixture(t)
	must(t, state.Save(f.cfg.StatePath, state.State{LastExchange: clock.Now().Add(-10 * time.Minute)}))
	f.rt.add(tenantID)
	f.run()
	rep := f.do(api.OpStatus)
	if rep.Phase != string(state.Lending) || len(rep.Holds) != 0 {
		t.Fatalf("status %+v, want lending with no holds", rep)
	}
	if !f.loadState().NeedsReconcile {
		t.Fatal("NeedsReconcile not set at start")
	}
	time.Sleep(500 * time.Millisecond)
	if got := f.rt.stopped(); len(got) != 0 {
		t.Fatalf("stopped %v at start", got)
	}
}

// TestReconcileKillsOrphans runs with the reaper on: the tenant whose pod
// is still bound stays, the orphan is stopped, and the machine lends
// throughout.
func TestReconcileKillsOrphans(t *testing.T) {
	f, srv, clock := silentFixture(t)
	f.rt.add(tenantID)
	f.rt.uids[tenantID] = "uid-live"
	f.rt.add(otherID)
	f.rt.uids[otherID] = "uid-gone"
	f.run()
	f.waitPhase(state.Lending)
	clock.Add(time.Hour)
	eventually(t, "NeedsReconcile on disk", func() bool { return f.loadState().NeedsReconcile })

	srv.set(joinproto.ReportAnswer{LivePods: []string{"uid-live"}}, nil)
	eventually(t, "the flag cleared", func() bool { return !f.loadState().NeedsReconcile })
	if got := f.rt.stopped(); !slices.Equal(got, []string{otherID}) {
		t.Fatalf("stopped %v, want only the orphan", got)
	}
	time.Sleep(300 * time.Millisecond)
	if got := f.rt.stopped(); !slices.Equal(got, []string{otherID}) {
		t.Fatalf("stopped %v later, want only the orphan", got)
	}
	f.waitPhase(state.Lending)
}

// TestReconcileRuntimeDownRetries checks a reconcile that cannot list the
// tenants, as when the agent starts before containerd, kills nothing and
// quarantines nothing. It keeps the flag and succeeds on a later answer.
func TestReconcileRuntimeDownRetries(t *testing.T) {
	f, srv, clock := silentFixture(t)
	f.rt.add(otherID)
	f.rt.uids[otherID] = "uid-gone"
	f.run()
	f.waitPhase(state.Lending)
	f.rt.mu.Lock()
	f.rt.listErr = errors.New("containerd not up")
	f.rt.mu.Unlock()
	clock.Add(time.Hour)
	eventually(t, "NeedsReconcile on disk", func() bool { return f.loadState().NeedsReconcile })

	logs := captureLog(t)
	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	time.Sleep(time.Second)
	st := f.loadState()
	if len(st.Holds) != 0 || !st.NeedsReconcile {
		t.Fatalf("with the runtime down: holds %v, flag %v, want no hold and the flag", st.Holds, st.NeedsReconcile)
	}
	// Many answers came, and the failure is logged once for the streak.
	if n := strings.Count(logs.String(), "reconcile failed"); n != 1 {
		t.Fatalf("reconcile failed logged %d times with the runtime down, want once:\n%s", n, logs.String())
	}
	if rep := f.do(api.OpStatus); rep.Phase != string(state.Lending) {
		t.Fatalf("phase %s with the runtime down, want lending", rep.Phase)
	}

	f.rt.mu.Lock()
	f.rt.listErr = nil
	f.rt.mu.Unlock()
	eventually(t, "the flag cleared", func() bool { return !f.loadState().NeedsReconcile })
	if got := f.rt.stopped(); !slices.Equal(got, []string{otherID}) {
		t.Fatalf("stopped %v, want the orphan", got)
	}
	if st := f.loadState(); len(st.Holds) != 0 {
		t.Fatalf("holds %v after the reconcile", st.Holds)
	}
}

// TestReconcileVerifyFailedQuarantines checks an orphan process that stays
// on the card sets verify-failed and keeps the flag.
func TestReconcileVerifyFailedQuarantines(t *testing.T) {
	f, srv, clock := silentFixture(t)
	pidDir := filepath.Join(f.cfg.ProcRoot, "4243")
	must(t, os.MkdirAll(pidDir, 0o755))
	must(t, os.WriteFile(filepath.Join(pidDir, "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-pod2.slice/cri-containerd-"+otherID+".scope\n"), 0o644))
	f.gpu.Add("GPU-0", gpu.Process{PID: 4243, UsedBytes: 1 << 30, Compute: true})
	f.rt.add(otherID)
	f.rt.uids[otherID] = "uid-gone"
	f.run()
	f.waitPhase(state.Lending)
	clock.Add(time.Hour)
	eventually(t, "NeedsReconcile on disk", func() bool { return f.loadState().NeedsReconcile })

	srv.set(joinproto.ReportAnswer{LivePods: []string{}}, nil)
	f.waitPhase(state.Quarantined)
	st := f.loadState()
	if _, ok := st.Holds[state.VerifyFailed]; !ok {
		t.Fatalf("holds %v, want verify-failed", st.Holds)
	}
	if !st.NeedsReconcile {
		t.Fatal("flag cleared after a failed verify")
	}
}

// lockedBuffer is a log destination safe for the daemon's goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLog sends the standard logger to a buffer until the test ends.
func captureLog(t *testing.T) *lockedBuffer {
	buf := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(io.MultiWriter(prev, buf))
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

// TestPodFWInstalledBeforeLending checks a joined agent puts the pod
// firewall in place for its pod range, and that nothing is held.
func TestPodFWInstalledBeforeLending(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fw := podfw.NewFake()
	f.cfg.PodFW = fw
	f.run()
	rep := f.waitPhase(state.Lending)
	if len(rep.Holds) != 0 {
		t.Errorf("holds %v", rep.Holds)
	}
	// The DNS drops for other interfaces come before the RETURN.
	want := "! -i cni0 -d 10.40.1.1/32 -p udp --dport 53 -j DROP"
	if r := fw.Rules(false); len(r) == 0 || r[0] != want {
		t.Errorf("rules %q, want %q first", r, want)
	}
	if r := fw.Rules(false); !slices.Contains(r, "-d 10.40.1.1/32 -p udp --dport 53 -j RETURN") {
		t.Errorf("no DNS rule to the gateway in %q", r)
	}
}

// TestPodFWFailureHoldsThenClears checks a failing install keeps the gate
// shut with the podfw hold saved, retries, and on success clears that hold
// and only that one.
func TestPodFWFailureHoldsThenClears(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fw := podfw.NewFake()
	fw.SetErr(errors.New("iptables: no permission"))
	f.cfg.PodFW = fw
	f.persist(state.Pause)
	f.run()

	rep := f.do(api.OpStatus)
	if rep.Phase != string(state.Quarantined) || !slices.Contains(rep.Holds, string(state.PodFW)) {
		t.Fatalf("status %+v, want quarantined with podfw", rep)
	}
	st, err := state.Load(f.cfg.StatePath)
	must(t, err)
	if _, ok := st.Holds[state.PodFW]; !ok {
		t.Fatalf("podfw hold not saved: %v", st.Holds)
	}
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	if r, err := hc.Do(api.Request{Op: api.OpAdmit, ID: "c1", Namespace: "team", Pod: "p"}); err != nil || r.OK {
		t.Fatalf("admit with the pod firewall failed = %+v, %v", r, err)
	}

	fw.SetErr(nil)
	eventually(t, "the podfw hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.PodFW))
	})
	rep = f.do(api.OpStatus)
	if !slices.Equal(rep.Holds, []string{string(state.Pause)}) {
		t.Errorf("holds %v after the clear, want only pause", rep.Holds)
	}
}

// TestPodFWHoldFromEarlierRunClears checks a podfw hold left in the state
// file goes once the install works.
func TestPodFWHoldFromEarlierRunClears(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fw := podfw.NewFake()
	f.cfg.PodFW = fw
	f.persist(state.PodFW)
	f.run()
	f.waitPhase(state.Lending)
	if !fw.HasChain(false) {
		t.Error("the pod firewall was never installed")
	}
}

// TestPodNSWritesResolvConfAndServes checks a joined agent names the bridge
// gateway in kubelet's resolv.conf and holds nothing, so the forwarder bound.
func TestPodNSWritesResolvConfAndServes(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	f.run()
	rep := f.waitPhase(state.Lending)
	if len(rep.Holds) != 0 {
		t.Errorf("holds %v", rep.Holds)
	}
	b, err := os.ReadFile(f.cfg.ResolvConf)
	must(t, err)
	if string(b) != "nameserver 10.40.1.1\n" {
		t.Errorf("resolv.conf %q", b)
	}
}

// TestPodNSBindFailureHoldsThenClears checks a forwarder that cannot bind
// keeps the gate shut with the podns hold saved, retries, and on success
// clears that hold and only that one.
func TestPodNSBindFailureHoldsThenClears(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	// A listener on every address of the port makes the gateway bind fail.
	busy, err := net.Listen("tcp", ":0")
	must(t, err)
	defer busy.Close()
	_, port, _ := net.SplitHostPort(busy.Addr().String())
	f.cfg.PodNSPort, _ = strconv.Atoi(port)
	f.persist(state.Pause)
	f.run()

	rep := f.do(api.OpStatus)
	if rep.Phase != string(state.Quarantined) || !slices.Contains(rep.Holds, string(state.PodNS)) {
		t.Fatalf("status %+v, want quarantined with podns", rep)
	}
	st, err := state.Load(f.cfg.StatePath)
	must(t, err)
	if _, ok := st.Holds[state.PodNS]; !ok {
		t.Fatalf("podns hold not saved: %v", st.Holds)
	}
	hc, err := api.Dial(f.cfg.HookSocket)
	must(t, err)
	if r, err := hc.Do(api.Request{Op: api.OpAdmit, ID: "c1", Namespace: "team", Pod: "p"}); err != nil || r.OK {
		t.Fatalf("admit with the DNS forwarder down = %+v, %v", r, err)
	}

	busy.Close()
	eventually(t, "the podns hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.PodNS))
	})
	rep = f.do(api.OpStatus)
	if !slices.Equal(rep.Holds, []string{string(state.Pause)}) {
		t.Errorf("holds %v after the clear, want only pause", rep.Holds)
	}
}

// TestPodNSOnlyUpstreamIsGatewayHolds checks a host whose only resolver is
// the bridge gateway stays held, whatever the retries do.
func TestPodNSOnlyUpstreamIsGatewayHolds(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	must(t, os.WriteFile(f.cfg.UpstreamFiles[0], []byte("nameserver 10.40.1.1\n"), 0o644))
	f.run()
	time.Sleep(300 * time.Millisecond)
	rep := f.do(api.OpStatus)
	if rep.Phase != string(state.Quarantined) || !slices.Contains(rep.Holds, string(state.PodNS)) {
		t.Fatalf("status %+v, want quarantined with podns", rep)
	}
	// A real resolver clears it.
	must(t, os.WriteFile(f.cfg.UpstreamFiles[0], []byte("nameserver 192.0.2.53\n"), 0o644))
	eventually(t, "the podns hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.PodNS))
	})
}

// TestPodNSStoppedForwarderHoldsAndRebinds checks that when the forwarder
// stops under a running agent the podns hold is saved, and that a rebind
// clears it.
func TestPodNSStoppedForwarderHoldsAndRebinds(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	bound := make(chan *podns.Forwarder, 4)
	podnsBound = func(p *podns.Forwarder) { bound <- p }
	t.Cleanup(func() { podnsBound = nil })
	f.run()
	fw := <-bound
	f.waitPhase(state.Lending)

	// Hold the port so the rebind fails while the stop is observed.
	fw.Close()
	busy, err := net.Listen("tcp", ":"+strconv.Itoa(f.cfg.PodNSPort))
	must(t, err)
	defer busy.Close()
	eventually(t, "the podns hold", func() bool {
		return slices.Contains(f.do(api.OpStatus).Holds, string(state.PodNS))
	})
	st, err := state.Load(f.cfg.StatePath)
	must(t, err)
	if _, ok := st.Holds[state.PodNS]; !ok {
		t.Fatalf("podns hold not saved: %v", st.Holds)
	}

	busy.Close()
	eventually(t, "the podns hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.PodNS))
	})
	if len(bound) == 0 {
		t.Error("the forwarder was not bound again")
	}
}

// TestPodFWReinstalledAfterLoss checks the pod firewall is put back when
// something removes it, and that a failing install on a later tick sets the
// podfw hold and a working one clears it.
func TestPodFWReinstalledAfterLoss(t *testing.T) {
	nodes(t)
	f := newFixture(t)
	f.joined()
	fw := podfw.NewFake()
	f.cfg.PodFW = fw
	f.persist(state.Pause)
	f.run()
	f.do(api.OpStatus)
	eventually(t, "the first install", func() bool { return fw.HasChain(false) })

	fw.Wipe()
	eventually(t, "the install to run again", func() bool {
		return fw.HasChain(false) && fw.Jumps(false, "FORWARD") > 0
	})

	fw.Wipe()
	fw.SetErr(errors.New("iptables: gone"))
	eventually(t, "the podfw hold", func() bool {
		return slices.Contains(f.do(api.OpStatus).Holds, string(state.PodFW))
	})
	fw.SetErr(nil)
	eventually(t, "the podfw hold to clear", func() bool {
		return !slices.Contains(f.do(api.OpStatus).Holds, string(state.PodFW))
	})
	if rep := f.do(api.OpStatus); !slices.Equal(rep.Holds, []string{string(state.Pause)}) {
		t.Errorf("holds %v, want only pause", rep.Holds)
	}
	if !fw.HasChain(false) {
		t.Error("chain not back")
	}
}
