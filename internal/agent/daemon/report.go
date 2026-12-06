package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/juanfont/scavengers/internal/agent/report"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// maxAnswer bounds the server's answer to a report.
const maxAnswer = 1 << 20

// reportPost returns the Post a reporter uses: a signed POST to the agent
// API on the server's tailnet address, through the tailnet node, bounded by
// report.PostTimeout. Tests replace it.
var reportPost = func(n node, serverIP string, key ed25519.PrivateKey) func(context.Context, []byte) ([]byte, error) {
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
		Version:  buildVersion(),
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

// buildVersion is the agent's module version, or its VCS revision for a
// development build.
var buildVersion = sync.OnceValue(func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := bi.Main.Version
	if v != "" && v != "(devel)" {
		return v
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return "devel-" + s.Value
		}
	}
	return "devel"
})
