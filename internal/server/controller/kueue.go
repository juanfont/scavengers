// Package controller keeps Kueue's objects in line with the config and the
// cards machines lend.
package controller

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/juanfont/scavengers/internal/server/types"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

const (
	fieldManager = "scav-controller"
	kueueAPI     = "kueue.x-k8s.io/v1beta2"
	cohortName   = "org"
	classLabel   = "node-restriction.kubernetes.io/scav-gpu-class"
)

var (
	flavorGVR       = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "resourceflavors"}
	clusterQueueGVR = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "clusterqueues"}
	localQueueGVR   = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "localqueues"}
	namespaceGVR    = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
)

// Amount is what a team may use of one class.
type Amount struct {
	GPUs        int64
	CPU, Memory resource.Quantity
}

// Quota is keyed by team and then by class. A missing entry is zero.
type Quota map[string]map[string]Amount

// Desired is every object the controller owns.
type Desired struct {
	Namespaces, LocalQueues, ClusterQueues, Flavors []*unstructured.Unstructured
}

func metav1GetOptions() metav1.GetOptions { return metav1.GetOptions{} }

func quantity(q resource.Quantity) string {
	if q.IsZero() {
		return "0"
	}
	return q.String()
}

// KueueObjects builds the flavors, queues and namespaces for the teams and
// classes. Every team lists every class.
func KueueObjects(teams []types.Team, classes []string, quota Quota) Desired {
	var d Desired
	for _, class := range classes {
		d.Flavors = append(d.Flavors, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "ResourceFlavor",
			"metadata":   map[string]any{"name": class},
			"spec": map[string]any{
				"nodeLabels": map[string]any{classLabel: class},
			},
		}})
	}

	for _, t := range teams {
		flavors := make([]any, 0, len(classes))
		for _, class := range classes {
			a := quota[t.Name][class]
			flavors = append(flavors, map[string]any{
				"name": class,
				"resources": []any{
					map[string]any{"name": "cpu", "nominalQuota": quantity(a.CPU)},
					map[string]any{"name": "memory", "nominalQuota": quantity(a.Memory)},
					map[string]any{"name": "nvidia.com/gpu", "nominalQuota": fmt.Sprintf("%d", a.GPUs)},
				},
			})
		}

		d.ClusterQueues = append(d.ClusterQueues, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "ClusterQueue",
			"metadata":   map[string]any{"name": t.Name},
			"spec": map[string]any{
				"cohortName": cohortName,
				"namespaceSelector": map[string]any{
					"matchLabels": map[string]any{"scav.dev/team": t.Name},
				},
				"preemption": map[string]any{
					"reclaimWithinCohort": "Any",
					"withinClusterQueue":  "LowerPriority",
				},
				"flavorFungibility": map[string]any{"whenCanPreempt": "MayStopSearch"},
				"resourceGroups": []any{map[string]any{
					"coveredResources": []any{"cpu", "memory", "nvidia.com/gpu"},
					"flavors":          flavors,
				}},
			},
		}})

		d.Namespaces = append(d.Namespaces, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]any{
				"name": t.Name,
				"labels": map[string]any{
					"scav.dev/tenant": "true",
					"scav.dev/team":   t.Name,
				},
			},
		}})

		d.LocalQueues = append(d.LocalQueues, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "LocalQueue",
			"metadata":   map[string]any{"name": "default", "namespace": t.Name},
			"spec":       map[string]any{"clusterQueue": t.Name},
		}})
	}
	return d
}

func apply(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource, o *unstructured.Unstructured) error {
	data, err := json.Marshal(o.Object)
	if err != nil {
		return err
	}
	force := true
	_, err = dyn.Resource(gvr).Namespace(o.GetNamespace()).Patch(ctx, o.GetName(),
		k8stypes.ApplyPatchType, data, metav1.PatchOptions{FieldManager: fieldManager, Force: &force})
	if err != nil {
		return fmt.Errorf("apply %s %s: %w", gvr.Resource, o.GetName(), err)
	}
	return nil
}

// ApplyKueue server-side applies d in the order flavors, cluster queues,
// namespaces, local queues. It never deletes anything.
func ApplyKueue(ctx context.Context, dyn dynamic.Interface, d Desired) error {
	for _, s := range []struct {
		gvr  schema.GroupVersionResource
		objs []*unstructured.Unstructured
	}{
		{flavorGVR, d.Flavors},
		{clusterQueueGVR, d.ClusterQueues},
		{namespaceGVR, d.Namespaces},
		{localQueueGVR, d.LocalQueues},
	} {
		for _, o := range s.objs {
			if err := apply(ctx, dyn, s.gvr, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// HoldAll sets spec.stopPolicy to Hold or None on every team ClusterQueue.
func HoldAll(ctx context.Context, dyn dynamic.Interface, on bool) error {
	policy := "None"
	if on {
		policy = "Hold"
	}
	list, err := dyn.Resource(clusterQueueGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list cluster queues: %w", err)
	}
	patch := []byte(fmt.Sprintf(`{"spec":{"stopPolicy":%q}}`, policy))
	for _, cq := range list.Items {
		_, err := dyn.Resource(clusterQueueGVR).Patch(ctx, cq.GetName(), k8stypes.MergePatchType, patch,
			metav1.PatchOptions{FieldManager: fieldManager})
		if err != nil {
			return fmt.Errorf("hold cluster queue %s: %w", cq.GetName(), err)
		}
	}
	return nil
}
