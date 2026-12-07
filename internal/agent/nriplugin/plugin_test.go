package nriplugin

import (
	"context"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/juanfont/scavengers/internal/agent/gate"
)

func TestPluginRefusesWhileShut(t *testing.T) {
	g := gate.New()
	g.Open()
	p := NewPlugin(g, map[string]bool{"kube-system": true})
	pod := &api.PodSandbox{Namespace: "t", Name: "p"}
	c := &api.Container{Id: "c1", Name: "c"}
	if err := p.StartContainer(context.Background(), pod, c); err != nil {
		t.Fatalf("open gate: %v", err)
	}
	g.Shut()
	err := p.StartContainer(context.Background(), pod, c)
	if err == nil || err.Error() != "scav gate shut" {
		t.Fatalf("got %v", err)
	}
	ex := &api.PodSandbox{Namespace: "kube-system"}
	if err := p.StartContainer(context.Background(), ex, c); err != nil {
		t.Fatalf("exempt: %v", err)
	}
}

func TestPluginSettlesOnPostStart(t *testing.T) {
	g := gate.New()
	g.Open()
	if err := g.Admit(gate.Admission{ID: "c1", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	g.Admit(gate.Admission{ID: "c2", At: time.Now()})
	p := NewPlugin(g, nil)
	pod := &api.PodSandbox{}
	if err := p.PostStartContainer(context.Background(), pod, &api.Container{Id: "c1"}); err != nil {
		t.Fatal(err)
	}
	if n := len(g.Inflight()); n != 1 {
		t.Fatalf("inflight %d", n)
	}
	if err := p.RemoveContainer(context.Background(), pod, &api.Container{Id: "c2"}); err != nil {
		t.Fatal(err)
	}
	if n := len(g.Inflight()); n != 0 {
		t.Fatalf("inflight %d", n)
	}
}

func TestPluginTellsRefusals(t *testing.T) {
	g := gate.New()
	g.Open()
	p := NewPlugin(g, map[string]bool{"kube-system": true})
	var got []string
	p.OnRefused = func(ns, pod, uid string) { got = append(got, ns+"/"+pod+"/"+uid) }
	pod := &api.PodSandbox{Namespace: "t", Name: "p", Uid: "u1"}
	c := &api.Container{Id: "c1", Name: "c"}
	if err := p.StartContainer(context.Background(), pod, c); err != nil {
		t.Fatal(err)
	}
	g.Shut()
	if err := p.StartContainer(context.Background(), pod, c); err == nil {
		t.Fatal("want refusal")
	}
	if err := p.StartContainer(context.Background(), &api.PodSandbox{Namespace: "kube-system", Uid: "u2"}, c); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "t/p/u1" {
		t.Fatalf("refusals told %v, want the one tenant start", got)
	}
}
