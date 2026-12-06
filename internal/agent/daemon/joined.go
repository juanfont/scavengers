package daemon

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/scavengers/internal/agent/dnat"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/report"
	"github.com/juanfont/scavengers/internal/agent/tailnet"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// node is the tailnet node as the agent uses it.
type node interface {
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

// listenTCP opens the forwarder's listener. Tests replace it.
var listenTCP = net.Listen

// startNode starts the tailnet node. Tests replace it.
var startNode = func(ctx context.Context, c tailnet.Config) node { return tailnet.Start(ctx, c) }

// loadJoin reads join.json. A missing file means the machine has not
// joined. Any other problem is logged and also means not joined, so the
// agent runs as it would without it.
func loadJoin(path string) (join.State, bool) {
	st, err := join.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return join.State{}, false
	}
	if err != nil {
		log.Printf("joined: %v, not starting the tailnet or k3s", err)
		return join.State{}, false
	}
	if st.NodeName == "" || st.ControlURL == "" || st.ServerTailnetIP == "" {
		log.Printf("joined: %s lacks the node name, control URL or server address, not starting the tailnet or k3s", path)
		return join.State{}, false
	}
	return st, true
}

// joined is what a machine that has joined runs beside the gate: the
// tailnet node, the forwarder to the API server, the DNAT rule that sends
// the API server's virtual address to the forwarder, and the k3s agent.
// None of it touches holds or reclaim; a failure here is logged and
// retried, never fatal. The gate opens only after the first check, so a
// slow iptables delays it, by up to about 20 s, and never opens it early.
type joined struct {
	cfg  Config
	node node
	fwd  *tailnet.Forwarder
	sup  *supervisor

	// fwdCtx ends the forwarder, after k3s has stopped.
	fwdCtx  context.Context
	stopFwd context.CancelFunc
	fwdWG   sync.WaitGroup

	// listening is true while the forwarder serves. The forwarder clears it
	// when its listener fails for good, so the next check listens again.
	listening          atomic.Bool
	ruleOK, k3sStarted bool
	// installed is true once this agent has inserted the rule, so shutdown
	// removes it.
	installed bool
	k3sDone   chan struct{}
	// rep reports to the server. It is nil when the incarnation key cannot
	// be read; the rest still runs.
	rep     *report.Reporter
	repDone chan struct{}
	// listenFailing and ruleFailing log a failure once until it clears.
	listenFailing, ruleFailing bool
}

// startJoined starts the node and makes a first try at the forwarder, the
// rule and k3s, in that order. Run calls it before Machine.Start, so the
// gate waits for this first try. run retries what failed and keeps the rule
// in place.
func startJoined(ctx context.Context, c Config, st join.State, snapshot func(nodeName string) joinproto.Report) *joined {
	log.Printf("joined: as %s, control %s, API server at %s over the tailnet", st.NodeName, st.ControlURL, st.ServerTailnetIP)
	n := startNode(context.Background(), tailnet.Config{
		Dir:        c.TailnetDir,
		Hostname:   st.NodeName,
		ControlURL: st.ControlURL,
		AuthKey:    st.TailnetKey,
	})
	j := &joined{
		cfg:  c,
		node: n,
		fwd: &tailnet.Forwarder{
			Dial:   n.Dial,
			Target: net.JoinHostPort(st.ServerTailnetIP, "6443"),
		},
		sup: &supervisor{
			cmd: func(context.Context) *exec.Cmd {
				return exec.Command(c.K3s, "agent", "--config", c.K3sConfig)
			},
			min:        k3sBackoffMin,
			max:        k3sBackoffMax,
			resetAfter: k3sResetAfter,
			grace:      k3sGrace,
			logf:       log.Printf,
		},
		k3sDone: make(chan struct{}),
		repDone: make(chan struct{}),
	}
	if key, err := join.LoadIdentity(c.IdentityPath); err != nil {
		log.Printf("joined: incarnation key: %v, not reporting to the server", err)
	} else {
		j.rep = report.New(report.Config{
			Interval: c.ReportInterval,
			Snapshot: func() joinproto.Report { return snapshot(st.NodeName) },
			Post:     reportPost(n, st.ServerTailnetIP, key),
		})
	}
	j.fwdCtx, j.stopFwd = context.WithCancel(context.Background())
	j.check(ctx)
	return j
}

// run keeps the rule in place and retries what failed until ctx ends, then
// stops k3s, the forwarder, the rule if this agent put it in, and the node,
// in that order. The reporter runs beside it and stops before the node.
func (j *joined) run(ctx context.Context) {
	if j.rep != nil {
		go func() {
			defer close(j.repDone)
			j.rep.Run(ctx)
		}()
	} else {
		close(j.repDone)
	}
	t := time.NewTicker(j.cfg.DNATInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			j.stop()
			return
		case <-t.C:
			j.check(ctx)
		}
	}
}

// check listens if not yet listening, puts the rule back if it is missing,
// and starts k3s once both are done.
func (j *joined) check(ctx context.Context) {
	if !j.listening.Load() {
		l, err := listenTCP("tcp", j.cfg.ForwardAddr)
		switch {
		case err != nil && !j.listenFailing:
			log.Printf("joined: forwarder cannot listen, retrying every %s: %v", j.cfg.DNATInterval, err)
			j.listenFailing = true
		case err == nil:
			log.Printf("joined: forwarding %s to %s over the tailnet", l.Addr(), j.fwd.Target)
			j.listening.Store(true)
			j.listenFailing = false
			j.fwdWG.Go(func() {
				if err := j.fwd.Serve(j.fwdCtx, l); err != nil {
					log.Printf("joined: forwarder stopped, listening again at the next check: %v", err)
				}
				j.listening.Store(false)
			})
		}
	}

	inserted, err := dnat.Ensure(ctx, j.cfg.Iptables)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return
		}
		if !j.ruleFailing {
			log.Printf("joined: DNAT rule: %v, retrying every %s", err, j.cfg.DNATInterval)
		}
		j.ruleOK, j.ruleFailing = false, true
	default:
		if inserted {
			j.installed = true
			log.Printf("joined: DNAT rule for the API server put in place")
		} else if j.ruleFailing {
			log.Printf("joined: DNAT rule in place again")
		}
		j.ruleOK, j.ruleFailing = true, false
	}

	if j.listening.Load() && j.ruleOK && !j.k3sStarted {
		j.k3sStarted = true
		log.Printf("joined: starting %s agent --config %s", j.cfg.K3s, j.cfg.K3sConfig)
		go func() {
			defer close(j.k3sDone)
			j.sup.run(ctx)
		}()
	}
}

func (j *joined) stop() {
	if j.k3sStarted {
		<-j.k3sDone
	}
	<-j.repDone
	if j.rep != nil {
		// Posts of reclaimed pods end within their 2 s window.
		j.rep.Wait()
	}
	j.stopFwd()
	j.fwdWG.Wait()
	if j.installed {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if _, err := dnat.Remove(ctx, j.cfg.Iptables); err != nil {
			log.Printf("joined: removing the DNAT rule: %v", err)
		}
		cancel()
	}
	if err := j.node.Close(); err != nil {
		log.Printf("joined: closing the tailnet node: %v", err)
	}
}
