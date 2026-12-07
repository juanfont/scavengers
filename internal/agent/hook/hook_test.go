package hook

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func admitYes(api.Request) (api.Reply, error) { return api.Reply{OK: true}, nil }

func TestDelayFileDelaysAdmittedStart(t *testing.T) {
	for _, v := range []string{"200", "200ms\n"} {
		f := filepath.Join(t.TempDir(), "hook-delay")
		if err := os.WriteFile(f, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvDelayFile, f)
		start := time.Now()
		if err := Decide(strings.NewReader(state("container", "t")), exempt, admitYes); err != nil {
			t.Fatal(err)
		}
		if el := time.Since(start); el < 200*time.Millisecond {
			t.Fatalf("%q: returned after %v, want at least 200ms", v, el)
		}
	}
}

func TestDelayFileMissingNoDelay(t *testing.T) {
	t.Setenv(EnvDelayFile, filepath.Join(t.TempDir(), "absent"))
	start := time.Now()
	if err := Decide(strings.NewReader(state("container", "t")), exempt, admitYes); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("returned after %v", el)
	}
}

func TestDelayFileNotUsedOnRefusalOrExempt(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hook-delay")
	if err := os.WriteFile(f, []byte("2s"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvDelayFile, f)
	start := time.Now()
	refuse := func(api.Request) (api.Reply, error) { return api.Reply{Error: "gate shut"}, nil }
	if err := Decide(strings.NewReader(state("container", "t")), exempt, refuse); err == nil {
		t.Fatal("want refusal")
	}
	if err := Decide(strings.NewReader(state("container", "kube-system")), exempt, never(t)); err != nil {
		t.Fatal(err)
	}
	if err := Decide(strings.NewReader(state("sandbox", "t")), exempt, never(t)); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("delayed a start that was not admitted by the agent: %v", el)
	}
}

func TestHookSendsPodUID(t *testing.T) {
	st := `{"id":"abc","annotations":{"io.kubernetes.cri.container-type":"container",` +
		`"io.kubernetes.cri.sandbox-namespace":"t","io.kubernetes.cri.sandbox-name":"p",` +
		`"io.kubernetes.cri.sandbox-uid":"uid-1","io.kubernetes.cri.container-name":"c"}}`
	var got api.Request
	err := Decide(strings.NewReader(st), exempt,
		func(r api.Request) (api.Reply, error) { got = r; return api.Reply{Error: "machine is owner-held"}, nil })
	if err == nil {
		t.Fatal("want refusal")
	}
	if got.PodUID != "uid-1" || got.Namespace != "t" || got.Pod != "p" {
		t.Fatalf("request %+v", got)
	}

	// Without the annotation the request goes without a UID, and the
	// agent's answer still decides.
	got = api.Request{}
	if err := Decide(strings.NewReader(state("container", "t")), exempt,
		func(r api.Request) (api.Reply, error) { got = r; return api.Reply{Error: "shut"}, nil }); err == nil {
		t.Fatal("want refusal without a pod UID")
	}
	if got.Op != api.OpAdmit || got.PodUID != "" {
		t.Fatalf("request %+v", got)
	}

	// An annotation that is not a string refuses before asking the agent.
	bad := `{"id":"abc","annotations":{"io.kubernetes.cri.container-type":"container",` +
		`"io.kubernetes.cri.sandbox-namespace":"t","io.kubernetes.cri.sandbox-uid":7}}`
	if err := Decide(strings.NewReader(bad), exempt, never(t)); err == nil {
		t.Fatal("want refusal for a malformed annotation")
	}
}
