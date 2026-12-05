package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/juanfont/scavengers/internal/agent/gate"
)

const labelNamespace = "io.kubernetes.pod.namespace"

type agent struct {
	gate *gate.Gate
	rt   runtimeapi.RuntimeServiceClient

	// killMu serialises the reaper and reclaims.
	killMu sync.Mutex

	settleTimeout time.Duration
	verifyTimeout time.Duration
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	statePath := fs.String("state", "/var/lib/scav/gate.json", "gate state file")
	socket := fs.String("socket", defaultSocket, "agent socket")
	criSocket := fs.String("cri", "/run/k3s/containerd/containerd.sock", "CRI socket")
	nriSocket := fs.String("nri", "", "NRI socket; empty disables the NRI second barrier")
	_ = fs.Parse(args)

	log.SetFlags(log.Lmicroseconds)

	g, err := gate.Load(*statePath)
	if err != nil {
		log.Printf("%v", err)
	}
	conn, err := grpc.NewClient("unix://"+*criSocket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	a := &agent{
		gate:          g,
		rt:            runtimeapi.NewRuntimeServiceClient(conn),
		settleTimeout: 10 * time.Second,
		verifyTimeout: 15 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	log.Printf("gate loaded: open=%v reason=%q", g.IsOpen(), g.Reason())

	if err := os.MkdirAll(filepath.Dir(*socket), 0o755); err != nil {
		return err
	}
	_ = os.Remove(*socket)
	l, err := net.Listen("unix", *socket)
	if err != nil {
		return err
	}
	defer l.Close()

	go a.settleLoop(ctx)
	go a.reapLoop(ctx)
	if *nriSocket != "" {
		go runNRI(ctx, a, *nriSocket)
	}

	go func() {
		<-ctx.Done()
		l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go a.serve(ctx, c)
	}
}

func (a *agent) serve(ctx context.Context, c net.Conn) {
	defer c.Close()
	var req request
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		return
	}
	var rep reply
	switch req.Op {
	case "admit":
		err := a.gate.Admit(gate.Admission{ID: req.ID, Namespace: req.Namespace, Pod: req.Pod})
		if err != nil {
			rep.Error = "gate shut: " + a.gate.Reason()
			log.Printf("hook: refused %s %s/%s/%s", short(req.ID), req.Namespace, req.Pod, req.Container)
		} else {
			rep.OK = true
			log.Printf("hook: admitted %s %s/%s/%s", short(req.ID), req.Namespace, req.Pod, req.Container)
		}
	case "reclaim":
		rep = a.reclaim(ctx, "owner")
	case "release":
		if err := a.gate.Open(); err != nil {
			rep.Error = err.Error()
		} else {
			rep.OK = true
			log.Printf("gate opened")
		}
	case "status":
		rep.OK = true
	default:
		rep.Error = "unknown op " + req.Op
	}
	rep.Open = a.gate.IsOpen()
	rep.Reason = a.gate.Reason()
	for _, in := range a.gate.Inflight() {
		rep.Inflight = append(rep.Inflight, short(in.ID))
	}
	_ = json.NewEncoder(c).Encode(rep)
}

// reclaim is gate, settle, kill, verify. It does not touch the API server or
// the kubelet; the CRI socket is containerd itself.
func (a *agent) reclaim(ctx context.Context, reason string) reply {
	rep := reply{Phases: map[string]string{}}
	t0 := time.Now()
	mark := func(p string, since time.Time) time.Time {
		now := time.Now()
		rep.Phases[p] = now.Sub(since).Round(time.Millisecond).String()
		return now
	}

	inflight, err := a.gate.Shut(reason)
	if err != nil {
		log.Printf("reclaim: state write failed, gate shut in memory: %v", err)
	}
	t := mark("gate", t0)
	log.Printf("reclaim: gate shut, %d in flight", len(inflight))

	// Settle: admitted starts must show up as running (or gone) before
	// the kill step can see them.
	deadline := time.Now().Add(a.settleTimeout)
	for len(a.gate.Inflight()) > 0 && time.Now().Before(deadline) {
		a.settleOnce(ctx)
		time.Sleep(20 * time.Millisecond)
	}
	t = mark("settle", t)

	a.killMu.Lock()
	defer a.killMu.Unlock()

	killed, err := a.killTenants(ctx)
	rep.Killed = killed
	t = mark("kill", t)
	if err != nil {
		rep.Error = "kill: " + err.Error()
	}

	// Verify: no tenant container running and nothing admitted unsettled.
	// GPU verification through NVML comes later; this checks containers.
	deadline = time.Now().Add(a.verifyTimeout)
	for {
		a.settleOnce(ctx)
		running, err := a.runningTenants(ctx)
		if err == nil && len(running) == 0 && len(a.gate.Inflight()) == 0 {
			break
		}
		if time.Now().After(deadline) {
			rep.Error = fmt.Sprintf("verify timed out: running=%d inflight=%d err=%v",
				len(running), len(a.gate.Inflight()), err)
			mark("verify", t)
			rep.Phases["total"] = time.Since(t0).Round(time.Millisecond).String()
			log.Printf("reclaim: FAILED %s", rep.Error)
			return rep
		}
		if len(running) > 0 {
			k, _ := a.killTenants(ctx)
			rep.Killed = append(rep.Killed, k...)
		}
		time.Sleep(20 * time.Millisecond)
	}
	mark("verify", t)
	rep.Phases["total"] = time.Since(t0).Round(time.Millisecond).String()
	rep.OK = rep.Error == ""
	log.Printf("reclaim: done in %s, killed %d", rep.Phases["total"], len(rep.Killed))
	return rep
}

func (a *agent) runningTenants(ctx context.Context) ([]*runtimeapi.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := a.rt.ListContainers(ctx, &runtimeapi.ListContainersRequest{
		Filter: &runtimeapi.ContainerFilter{
			State: &runtimeapi.ContainerStateValue{State: runtimeapi.ContainerState_CONTAINER_RUNNING},
		},
	})
	if err != nil {
		return nil, err
	}
	var out []*runtimeapi.Container
	for _, c := range resp.Containers {
		if !exemptNamespaces[c.Labels[labelNamespace]] {
			out = append(out, c)
		}
	}
	return out, nil
}

func (a *agent) killTenants(ctx context.Context) ([]string, error) {
	running, err := a.runningTenants(ctx)
	if err != nil {
		return nil, err
	}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		killed []string
		errs   []error
	)
	for _, c := range running {
		wg.Add(1)
		go func(c *runtimeapi.Container) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			// Timeout 0 is SIGKILL straight away: no grace on this path.
			_, err := a.rt.StopContainer(cctx, &runtimeapi.StopContainerRequest{ContainerId: c.Id, Timeout: 0})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", short(c.Id), err))
				return
			}
			killed = append(killed, fmt.Sprintf("%s %s/%s", short(c.Id), c.Labels[labelNamespace], c.Metadata.GetName()))
		}(c)
	}
	wg.Wait()
	return killed, errors.Join(errs...)
}

// settleOnce drops admissions whose containers are running, exited or gone.
func (a *agent) settleOnce(ctx context.Context) {
	for _, in := range a.gate.Inflight() {
		cctx, cancel := context.WithTimeout(ctx, time.Second)
		resp, err := a.rt.ContainerStatus(cctx, &runtimeapi.ContainerStatusRequest{ContainerId: in.ID})
		cancel()
		switch {
		case status.Code(err) == codes.NotFound:
			a.gate.Settled(in.ID)
		case err != nil:
			// keep it; unknown is not settled
		case resp.Status.State == runtimeapi.ContainerState_CONTAINER_RUNNING,
			resp.Status.State == runtimeapi.ContainerState_CONTAINER_EXITED:
			a.gate.Settled(in.ID)
		}
	}
}

func (a *agent) settleLoop(ctx context.Context) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.settleOnce(ctx)
		}
	}
}

// reapLoop is cleanup, not the barrier: while the gate is shut, any tenant
// container found running is killed. It also covers a machine that starts
// shut with stale containers from before a crash.
func (a *agent) reapLoop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if !a.gate.IsOpen() && a.killMu.TryLock() {
			if killed, err := a.killTenants(ctx); len(killed) > 0 || err != nil {
				log.Printf("reaper: killed %v err=%v", killed, err)
			}
			a.killMu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func runCLI(op string, _ []string) error {
	timeout := 5 * time.Second
	if op == "reclaim" {
		timeout = 60 * time.Second
	}
	t0 := time.Now()
	rep, err := call(envOr("SCAV_GATE_SOCKET", defaultSocket), request{Op: op}, timeout)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if op == "reclaim" {
		fmt.Printf("wall: %s\n", time.Since(t0).Round(time.Millisecond))
	}
	if !rep.OK {
		return errors.New(rep.Error)
	}
	return nil
}
