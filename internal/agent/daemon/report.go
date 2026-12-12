package daemon

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/juanfont/scavengers/internal/agent/report"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/version"
)

// maxAnswer bounds the server's answer to a report.
const maxAnswer = 1 << 20

// reportPost returns the Post a reporter uses: a signed POST to the agent
// API on the server's tailnet address, through the tailnet node, bounded by
// report.PostTimeout. Tests replace it.
var reportPost = func(n node, serverIP string, key *mldsa.PrivateKey) func(context.Context, []byte) ([]byte, error) {
	client := &http.Client{
		Transport: &http.Transport{DialContext: n.Dial},
		Timeout:   report.PostTimeout,
	}
	url := "http://" + net.JoinHostPort(serverIP, strconv.Itoa(joinproto.AgentAPIPort)) + joinproto.ReportPath
	return func(ctx context.Context, body []byte) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range joinproto.Sign(key, http.MethodPost, joinproto.ReportPath, body, time.Now()) {
			req.Header[k] = v
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("server answered %s", resp.Status)
		}
		return out, nil
	}
}

// snapshot is the report the agent sends, without Seq and Reclaimed. An
// unreadable GPU counts as none.
func (d *daemon) snapshot(nodeName string) joinproto.Report {
	gpus := 0
	if devs, err := d.cfg.GPU.Devices(); err == nil {
		gpus = len(devs)
	}
	st := d.m.Snapshot()
	holds := holdNames(st)
	if st.NeedsReconcile {
		// Not a hold, so the server can see it.
		holds = append(holds, string(state.UnreconciledWork))
		slices.Sort(holds)
	}
	return joinproto.Report{
		NodeName: nodeName,
		Phase:    string(d.m.Phase(d.reclaiming.Load())),
		Holds:    holds,
		GPUs:     gpus,
		Version:  version.String(),
	}
}

// phaseChanged sends a report at once, so the server's quota and held taint
// follow a reclaim, release or cooldown's end within a round trip. Before
// the reporter starts it does nothing. It runs under the machine's lock and
// only signals the reporter.
func (d *daemon) phaseChanged(state.Phase) {
	if r := d.reporter.Load(); r != nil {
		r.Now()
	}
}

// onTenants is reclaim's OnTenants. It copies the tenants and hands them to
// the reporter, which maps them to pods and sends them on its own
// goroutine. Without a reporter, on a machine that has not joined or before
// the reporter starts, it does nothing.
func (d *daemon) onTenants(cs []runtime.Container) {
	r := d.reporter.Load()
	if r == nil || len(cs) == 0 {
		return
	}
	cs = slices.Clone(cs)
	r.ReclaimedFrom(func() []joinproto.PodRef { return podRefs(cs) })
}

// podRefs maps containers to their pods, each pod once. A container with no
// pod name is skipped. One with no pod UID is kept, and the server will not
// match it to a pod.
func podRefs(cs []runtime.Container) []joinproto.PodRef {
	seen := map[joinproto.PodRef]bool{}
	var out []joinproto.PodRef
	for _, c := range cs {
		if c.Pod == "" {
			log.Printf("report: container %s has no pod name, not reported", short(c.ID))
			continue
		}
		if c.PodUID == "" {
			log.Printf("report: container %s of %s/%s has no pod UID, the server will not mark it", short(c.ID), c.Namespace, c.Pod)
		}
		p := joinproto.PodRef{Namespace: c.Namespace, Name: c.Pod, UID: c.PodUID}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// refusedMemory is how long a pod whose refused start was reported is
// remembered. Within it the pod is not reported again.
const refusedMemory = time.Hour

// refusedStart reports a tenant pod whose container start the gate refused,
// so the server marks it reclaimed and its Job keeps the retry. It goes out
// at once, as a reclaim's pods do, since the mark has to land within about
// a second of the pod failing. Each pod is reported once. A pod with no UID
// cannot be marked and is not reported. Before the reporter starts, early
// in startup or on a machine that has not joined, the refusal is only logged.
func (d *daemon) refusedStart(namespace, pod, uid string) {
	r := d.reporter.Load()
	switch {
	case uid == "":
		log.Printf("report: refused start of %s/%s has no pod UID, not reported", namespace, pod)
		return
	case r == nil:
		log.Printf("report: refused %s/%s (%s) not reported, the reporter has not started", namespace, pod, uid)
		return
	}
	now := time.Now()
	d.refusedMu.Lock()
	if d.refused == nil {
		d.refused = map[string]time.Time{}
	}
	for k, at := range d.refused {
		if now.Sub(at) > refusedMemory {
			delete(d.refused, k)
		}
	}
	_, seen := d.refused[uid]
	if !seen {
		d.refused[uid] = now
	}
	d.refusedMu.Unlock()
	if seen {
		return
	}
	log.Printf("report: refused start of %s/%s (%s) reported as reclaimed", namespace, pod, uid)
	r.Reclaimed([]joinproto.PodRef{{Namespace: namespace, Name: pod, UID: uid}})
}
