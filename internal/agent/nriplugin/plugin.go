// Package nriplugin is the second barrier. It refuses StartContainer while
// the gate is shut, which runs after the OCI hook and right before the task
// starts. NRI fails open when a plugin crashes or times out, so this only
// narrows the window the OCI hook leaves; it is never the barrier alone.
package nriplugin

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/juanfont/scavengers/internal/agent/gate"
)

type Plugin struct {
	g      *gate.Gate
	exempt map[string]bool
	// OnRefused, if set, is told of each start refused, with the pod's
	// namespace, name and UID. Set it before Run.
	OnRefused func(namespace, pod, uid string)
}

func NewPlugin(g *gate.Gate, exempt map[string]bool) *Plugin {
	return &Plugin{g: g, exempt: exempt}
}

func (p *Plugin) StartContainer(_ context.Context, pod *api.PodSandbox, c *api.Container) error {
	if p.exempt[pod.GetNamespace()] {
		return nil
	}
	if err := p.g.Check(); err != nil {
		log.Printf("nri: refused start %s/%s/%s", pod.GetNamespace(), pod.GetName(), c.GetName())
		if p.OnRefused != nil {
			p.OnRefused(pod.GetNamespace(), pod.GetName(), pod.GetUid())
		}
		return errors.New("scav gate shut")
	}
	return nil
}

func (p *Plugin) PostStartContainer(_ context.Context, _ *api.PodSandbox, c *api.Container) error {
	p.g.Settled(c.GetId())
	return nil
}

func (p *Plugin) RemoveContainer(_ context.Context, _ *api.PodSandbox, c *api.Container) error {
	p.g.Settled(c.GetId())
	return nil
}

// Run registers with NRI and reconnects every second until ctx is done.
func (p *Plugin) Run(ctx context.Context, socket string) {
	for ctx.Err() == nil {
		s, err := stub.New(p,
			stub.WithPluginName("scav-gate"),
			stub.WithPluginIdx("00"),
			stub.WithSocketPath(socket),
		)
		if err != nil {
			log.Printf("nri: %v", err)
		} else if err := s.Run(ctx); err != nil {
			log.Printf("nri: disconnected: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
