package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
)

// nriPlugin is the second barrier. It refuses StartContainer while the gate
// is shut, which runs after the OCI hook and right before the task starts.
// NRI fails open when a plugin crashes or times out, so this can only narrow
// the window the OCI hook leaves; it is never the barrier on its own.
type nriPlugin struct{ a *agent }

func (p *nriPlugin) StartContainer(_ context.Context, pod *api.PodSandbox, c *api.Container) error {
	if exemptNamespaces[pod.GetNamespace()] {
		return nil
	}
	if err := p.a.gate.Check(); err != nil {
		log.Printf("nri: refused start %s %s/%s/%s", short(c.GetId()), pod.GetNamespace(), pod.GetName(), c.GetName())
		return fmt.Errorf("scav gate shut: %s", p.a.gate.Reason())
	}
	return nil
}

func (p *nriPlugin) PostStartContainer(_ context.Context, _ *api.PodSandbox, c *api.Container) error {
	p.a.gate.Settled(c.GetId())
	return nil
}

func (p *nriPlugin) RemoveContainer(_ context.Context, _ *api.PodSandbox, c *api.Container) error {
	p.a.gate.Settled(c.GetId())
	return nil
}

func runNRI(ctx context.Context, a *agent, socket string) {
	for ctx.Err() == nil {
		s, err := stub.New(&nriPlugin{a: a},
			stub.WithPluginName("scav-gate"),
			stub.WithPluginIdx("00"),
			stub.WithSocketPath(socket),
		)
		if err != nil {
			log.Printf("nri: %v", err)
		} else if err := s.Run(ctx); err != nil {
			log.Printf("nri: disconnected: %v", err)
		}
		time.Sleep(time.Second)
	}
}
