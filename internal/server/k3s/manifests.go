package k3s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog/log"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/restmapper"

	"github.com/juanfont/scavengers/deploy"
)

const (
	// ControlPlaneLabel is set by k3s on the server node. NodeRestriction
	// stops agents from setting node-role labels, so it names the server
	// node and no machine.
	ControlPlaneLabel = "node-role.kubernetes.io/control-plane"

	kueueNamespace  = "kueue-system"
	kueueController = "kueue-controller-manager"
)

// ApplyManifests server-side applies Kueue and NVIDIA's device plugin with
// field manager FieldManager, keeps Kueue on the server node and waits until
// Kueue's webhook admits a LocalQueue. It returns an error when any of it
// fails. The device plugin's pods are not waited for, since only machines with
// a GPU run them.
func ApplyManifests(ctx context.Context, kube kubernetes.Interface, dyn dynamic.Interface) error {
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(kube.Discovery()))
	for _, m := range []struct {
		name string
		data []byte
	}{{"Kueue", deploy.Kueue}, {"NVIDIA device plugin", deploy.DevicePlugin}} {
		objs, err := ParseManifest(m.data)
		if err != nil {
			return fmt.Errorf("%s manifest: %w", m.name, err)
		}
		for _, o := range objs {
			PinKueue(o)
			if err := applyObject(ctx, dyn, mapper, o); err != nil {
				return fmt.Errorf("applying %s: %w", m.name, err)
			}
		}
		log.Info().Str("manifest", m.name).Int("objects", len(objs)).Msg("Applied")
	}
	if err := waitDeployment(ctx, kube, kueueNamespace, kueueController); err != nil {
		return fmt.Errorf("waiting for Kueue: %w", err)
	}
	return waitKueueWebhook(ctx, dyn, mapper)
}

// ParseManifest splits a multi-document YAML into objects.
func ParseManifest(data []byte) ([]*unstructured.Unstructured, error) {
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	var out []*unstructured.Unstructured
	for {
		o := &unstructured.Unstructured{}
		if err := dec.Decode(&o.Object); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		if len(o.Object) == 0 {
			continue
		}
		out = append(out, o)
	}
}

// PinKueue sets the nodeSelector that keeps Kueue's controller on the server
// node, where the API server reaches its webhook. Tenant pods run on the
// machines once they lend. It leaves other objects alone.
func PinKueue(o *unstructured.Unstructured) {
	if o.GetKind() != "Deployment" || o.GetNamespace() != kueueNamespace || o.GetName() != kueueController {
		return
	}
	_ = unstructured.SetNestedStringMap(o.Object, map[string]string{ControlPlaneLabel: "true"},
		"spec", "template", "spec", "nodeSelector")
}

func applyObject(ctx context.Context, dyn dynamic.Interface, mapper meta.ResettableRESTMapper, o *unstructured.Unstructured) error {
	gk := o.GroupVersionKind().GroupKind()
	var mapping *meta.RESTMapping
	// The CRDs just applied take a moment to appear in discovery.
	err := wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(context.Context) (bool, error) {
		var err error
		mapping, err = mapper.RESTMapping(gk, o.GroupVersionKind().Version)
		if meta.IsNoMatchError(err) {
			mapper.Reset()
			return false, nil
		}
		return err == nil, err
	})
	if err != nil {
		return fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
	}
	var ri dynamic.ResourceInterface = dyn.Resource(mapping.Resource)
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		ri = dyn.Resource(mapping.Resource).Namespace(o.GetNamespace())
	}
	data, err := json.Marshal(o.Object)
	if err != nil {
		return err
	}
	force := true
	if _, err := ri.Patch(ctx, o.GetName(), k8stypes.ApplyPatchType, data,
		metav1.PatchOptions{FieldManager: FieldManager, Force: &force}); err != nil {
		return fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
	}
	return nil
}

// waitDeployment waits until the Deployment's rollout is complete.
func waitDeployment(ctx context.Context, kube kubernetes.Interface, ns, name string) error {
	var last string
	err := wait.PollUntilContextTimeout(ctx, 2*time.Second, 5*time.Minute, true, func(ctx context.Context) (bool, error) {
		d, err := kube.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			last = "not found"
			return false, nil
		}
		if err != nil {
			return false, err
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		s := d.Status
		last = fmt.Sprintf("%d of %d ready", s.ReadyReplicas, want)
		return s.ObservedGeneration >= d.Generation && s.UpdatedReplicas == want &&
			s.Replicas == want && s.ReadyReplicas == want, nil
	})
	if err != nil {
		return fmt.Errorf("deployment %s/%s: %s: %w", ns, name, last, err)
	}
	return nil
}

// waitKueueWebhook waits until a server-side dry run of a LocalQueue succeeds,
// which it does once Kueue's webhooks answer.
func waitKueueWebhook(ctx context.Context, dyn dynamic.Interface, mapper meta.ResettableRESTMapper) error {
	gk := schema.GroupKind{Group: "kueue.x-k8s.io", Kind: "LocalQueue"}
	var mapping *meta.RESTMapping
	var err error
	probe := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "LocalQueue",
		"metadata":   map[string]any{"name": "webhook-probe", "namespace": "kube-system"},
		"spec":       map[string]any{"clusterQueue": "webhook-probe"},
	}}
	var last error
	err = wait.PollUntilContextTimeout(ctx, 2*time.Second, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
		if mapping == nil {
			if mapping, last = mapper.RESTMapping(gk, "v1beta2"); last != nil {
				mapping = nil
				mapper.Reset()
				return false, nil
			}
		}
		_, last = dyn.Resource(mapping.Resource).Namespace("kube-system").Create(ctx, probe,
			metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: FieldManager})
		return last == nil, nil
	})
	if err != nil {
		return fmt.Errorf("the Kueue webhook does not answer: %v", last)
	}
	return nil
}
