package deploy

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

func TestDevicePluginManifest(t *testing.T) {
	var ds appsv1.DaemonSet
	if err := yaml.UnmarshalStrict(DevicePlugin, &ds); err != nil {
		t.Fatal(err)
	}
	if ds.Name != "nvidia-device-plugin-daemonset" || ds.Namespace != "kube-system" {
		t.Fatalf("name %s/%s", ds.Namespace, ds.Name)
	}
	spec := ds.Spec.Template.Spec
	if len(spec.Containers) != 1 || spec.Containers[0].Image != "nvcr.io/nvidia/k8s-device-plugin:v0.20.2" {
		t.Fatalf("containers %+v", spec.Containers)
	}
	if spec.RuntimeClassName == nil || *spec.RuntimeClassName != "nvidia" {
		t.Fatalf("runtimeClassName %v", spec.RuntimeClassName)
	}
	have := map[string]bool{}
	for _, tol := range spec.Tolerations {
		have[tol.Key] = true
	}
	for _, k := range []string{"scav.dev/pending", "scav.dev/held", "nvidia.com/gpu"} {
		if !have[k] {
			t.Errorf("no toleration for %s", k)
		}
	}
	terms := spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchExpressions) != 1 ||
		terms[0].MatchExpressions[0].Key != "node-role.kubernetes.io/control-plane" ||
		terms[0].MatchExpressions[0].Operator != "DoesNotExist" {
		t.Fatalf("affinity %+v", terms)
	}
}
