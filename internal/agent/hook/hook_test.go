package hook

import (
	"errors"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/agent/api"
)

var exempt = map[string]bool{"kube-system": true}

func state(typ, ns string) string {
	s := `{"id":"abc","annotations":{"io.kubernetes.cri.sandbox-name":"p","io.kubernetes.cri.container-name":"c"`
	if typ != "" {
		s += `,"io.kubernetes.cri.container-type":"` + typ + `"`
	}
	if ns != "" {
		s += `,"io.kubernetes.cri.sandbox-namespace":"` + ns + `"`
	}
	return s + `}}`
}

func never(t *testing.T) func(api.Request) (api.Reply, error) {
	return func(api.Request) (api.Reply, error) {
		t.Error("admit must not be called")
		return api.Reply{}, nil
	}
}

func TestDecideSandboxAllowed(t *testing.T) {
	if err := Decide(strings.NewReader(state("sandbox", "tenant")), exempt, never(t)); err != nil {
		t.Fatal(err)
	}
}

func TestDecideExemptNamespaceAllowed(t *testing.T) {
	if err := Decide(strings.NewReader(state("container", "kube-system")), exempt, never(t)); err != nil {
		t.Fatal(err)
	}
}

func TestDecideNonCRIAllowed(t *testing.T) {
	if err := Decide(strings.NewReader(state("", "")), exempt, never(t)); err != nil {
		t.Fatal(err)
	}
}

func TestDecideAgentUnreachableRefuses(t *testing.T) {
	err := Decide(strings.NewReader(state("container", "t")), exempt,
		func(api.Request) (api.Reply, error) { return api.Reply{}, errors.New("dial") })
	if err == nil || !strings.HasPrefix(err.Error(), "scav gate: agent unreachable, refusing t/p") {
		t.Fatalf("got %v", err)
	}
}

func TestDecideRefusedRefuses(t *testing.T) {
	var got api.Request
	err := Decide(strings.NewReader(state("container", "t")), exempt,
		func(r api.Request) (api.Reply, error) { got = r; return api.Reply{Error: "gate shut"}, nil })
	if err == nil || !strings.HasPrefix(err.Error(), "scav gate: refusing t/p: gate shut") {
		t.Fatalf("got %v", err)
	}
	if got.Op != "admit" || got.ID != "abc" || got.Container != "c" {
		t.Fatalf("request %+v", got)
	}
}

func TestDecideAdmitted(t *testing.T) {
	err := Decide(strings.NewReader(state("container", "t")), exempt,
		func(api.Request) (api.Reply, error) { return api.Reply{OK: true}, nil })
	if err != nil {
		t.Fatal(err)
	}
}

func TestDecideBadJSONRefuses(t *testing.T) {
	if err := Decide(strings.NewReader("nope"), exempt, never(t)); err == nil {
		t.Fatal("want error")
	}
}
