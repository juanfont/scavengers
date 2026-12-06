package jobspec_test

import (
	"encoding/json"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/juanfont/scavengers/internal/cli/jobspec"
	"github.com/juanfont/scavengers/internal/server/controller"
	"github.com/juanfont/scavengers/internal/server/controller/celtest"
	"github.com/juanfont/scavengers/internal/server/types"
)

func q(s string) resource.Quantity { return resource.MustParse(s) }

func opts() jobspec.Options {
	return jobspec.Options{
		Team: "ml", Image: "ghcr.io/acme/Train:v1", Command: []string{"python", "t.py"},
		Env: map[string]string{"B": "2", "A": "1"},
		CPU: q("4"), Memory: q("16Gi"), Storage: q("20Gi"), UID: 1000, Backoff: 6,
	}
}

func unstructured(t *testing.T, o jobspec.Options) map[string]any {
	t.Helper()
	b, err := json.Marshal(jobspec.Build(o))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBuildPassesPolicies(t *testing.T) {
	slots := map[string]types.Slot{
		"small": {CPU: q("4"), Memory: q("16Gi")},
		"big":   {CPU: q("16"), Memory: q("64Gi")},
	}
	rules := controller.JobRules(slots)

	o := opts()
	if f := celtest.Failing(t, rules, unstructured(t, o)); len(f) != 0 {
		t.Fatalf("no class, failing rules %v", f)
	}
	// With the class label the big slot is allowed, so a label that did not
	// match the controller's would fail the slot rule.
	o.Class, o.CPU, o.Memory = "big", q("16"), q("64Gi")
	if f := celtest.Failing(t, rules, unstructured(t, o)); len(f) != 0 {
		t.Fatalf("class big, failing rules %v", f)
	}
	// The same size without a class must not fit.
	o.Class = ""
	if f := celtest.Failing(t, rules, unstructured(t, o)); !reflect.DeepEqual(f, []string{"slot"}) {
		t.Fatalf("big without class, failing rules %v, want slot", f)
	}
}

func TestBuildDefaults(t *testing.T) {
	j := jobspec.Build(opts())
	if j.Namespace != "ml" || j.Name != "" || j.GenerateName != "train-" {
		t.Fatalf("meta %q %q %q", j.Namespace, j.Name, j.GenerateName)
	}
	if *j.Spec.BackoffLimit != 6 {
		t.Fatal("backoff")
	}
	r := j.Spec.PodFailurePolicy.Rules[0]
	if r.Action != "Ignore" || r.OnPodConditions[0].Type != "scav.dev/Reclaimed" || r.OnPodConditions[0].Status != "True" {
		t.Fatalf("pod failure policy %+v", r)
	}
	p := j.Spec.Template.Spec
	if p.RestartPolicy != "Never" || *p.TerminationGracePeriodSeconds != 30 || p.NodeSelector != nil {
		t.Fatalf("pod spec %+v", p)
	}
	if !*p.SecurityContext.RunAsNonRoot || *p.SecurityContext.RunAsUser != 1000 || p.SecurityContext.SeccompProfile.Type != "RuntimeDefault" {
		t.Fatalf("pod security %+v", p.SecurityContext)
	}
	if len(p.Containers) != 1 || p.Containers[0].Name != "job" {
		t.Fatal("containers")
	}
	c := p.Containers[0]
	if *c.SecurityContext.AllowPrivilegeEscalation || !reflect.DeepEqual(c.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("container security %+v", c.SecurityContext)
	}
	if !reflect.DeepEqual(c.Resources.Requests, c.Resources.Limits) || len(c.Resources.Limits) != 4 {
		t.Fatalf("resources %+v", c.Resources)
	}
	g := c.Resources.Limits["nvidia.com/gpu"]
	if g.String() != "1" {
		t.Fatalf("gpu %s", g.String())
	}
	if len(c.Env) != 2 || c.Env[0].Name != "A" || c.Env[1].Name != "B" {
		t.Fatalf("env %+v", c.Env)
	}

	o := opts()
	o.Name, o.Class = "mine", "big"
	j = jobspec.Build(o)
	if j.Name != "mine" || j.GenerateName != "" || j.Spec.Template.Spec.NodeSelector[jobspec.ClassLabel] != "big" {
		t.Fatalf("named %+v", j.ObjectMeta)
	}
}

func TestBaseName(t *testing.T) {
	for in, want := range map[string]string{
		"nginx": "nginx", "nginx:1.2": "nginx", "reg.io:5000/a/My_App@sha256:abc": "my-app", "": "job", "/:": "job",
	} {
		if got := jobspec.BaseName(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
