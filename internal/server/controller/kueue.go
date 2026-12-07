// Package controller keeps Kueue's objects in line with the config and the
// cards machines lend.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/juanfont/scavengers/internal/server/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

func meta(name, namespace string) map[string]any {
	m := map[string]any{
		"name":   name,
		"labels": map[string]any{"app.kubernetes.io/managed-by": fieldManager},
	}
	if namespace != "" {
		m["namespace"] = namespace
	}
	return m
}

func withLabels(m, extra map[string]any) map[string]any {
	l := m["labels"].(map[string]any)
	for k, v := range extra {
		l[k] = v
	}
	return m
}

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
	// Cluster is cluster-scoped and applied first. Namespaced is applied
	// after the namespaces exist. TenancyObjects makes both.
	Cluster, Namespaced []*unstructured.Unstructured
}

func quantity(q resource.Quantity) string {
	if q.IsZero() {
		return "0"
	}
	return q.String()
}

// KueueObjects builds the flavors, queues and namespaces for the teams and
// classes. Every team lists every class. With hold every team ClusterQueue
// carries stopPolicy Hold, so a queue made during a hold starts held.
func KueueObjects(teams []types.Team, classes []string, quota Quota, hold bool) Desired {
	stopPolicy := "None"
	if hold {
		stopPolicy = "Hold"
	}
	var d Desired
	for _, class := range classes {
		d.Flavors = append(d.Flavors, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "ResourceFlavor",
			"metadata":   meta(class, ""),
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
			"metadata":   meta(t.Name, ""),
			"spec": map[string]any{
				"cohortName": cohortName,
				"stopPolicy": stopPolicy,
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
			"metadata": withLabels(meta(t.Name, ""), map[string]any{
				"scav.dev/tenant":                    "true",
				"scav.dev/team":                      t.Name,
				"pod-security.kubernetes.io/enforce": "restricted",
			}),
		}})

		d.LocalQueues = append(d.LocalQueues, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "LocalQueue",
			"metadata":   meta("default", t.Name),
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

// StaleClusterQueues lists the ClusterQueues the controller made for teams no
// longer in the config and returns them with zero quota for every resource
// and stopPolicy Hold, to be applied. Hold stops new admissions, so a removed
// team can't borrow from the cohort. They are not deleted, so the workloads
// they admitted keep running.
func StaleClusterQueues(ctx context.Context, dyn dynamic.Interface, teams []types.Team) ([]*unstructured.Unstructured, error) {
	list, err := dyn.Resource(clusterQueueGVR).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/managed-by=" + fieldManager,
	})
	if err != nil {
		return nil, fmt.Errorf("list clusterqueues: %w", err)
	}
	configured := map[string]bool{}
	for _, t := range teams {
		configured[t.Name] = true
	}
	var stale []*unstructured.Unstructured
	for _, cq := range list.Items {
		if configured[cq.GetName()] || cq.GetLabels()["app.kubernetes.io/managed-by"] != fieldManager {
			continue
		}
		spec, _, err := unstructured.NestedMap(cq.Object, "spec")
		if err != nil || spec == nil {
			return nil, fmt.Errorf("clusterqueue %s has no spec", cq.GetName())
		}
		spec["stopPolicy"] = "Hold"
		groups, _ := spec["resourceGroups"].([]any)
		for _, g := range groups {
			gm, _ := g.(map[string]any)
			flavors, _ := gm["flavors"].([]any)
			for _, f := range flavors {
				fm, _ := f.(map[string]any)
				res, _ := fm["resources"].([]any)
				for _, r := range res {
					if rm, ok := r.(map[string]any); ok {
						rm["nominalQuota"] = "0"
					}
				}
			}
		}
		stale = append(stale, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": kueueAPI,
			"kind":       "ClusterQueue",
			"metadata":   meta(cq.GetName(), ""),
			"spec":       spec,
		}})
	}
	return stale, nil
}

// ApplyKueue server-side applies d in the order cluster objects, flavors,
// cluster queues, namespaces, namespaced objects, local queues. It never
// deletes anything.
func ApplyKueue(ctx context.Context, dyn dynamic.Interface, d Desired) error {
	// A refused cluster object, as a changed RuntimeClass handler can be,
	// must not stop quota and holds, so its error waits until the end.
	var errs []error
	// The tenant RoleBindings need the admission policies, which are the
	// only check on a Job's fields, so they wait until the policies apply.
	policiesFailed := false
	for _, o := range d.Cluster {
		if err := applyKind(ctx, dyn, o); err != nil {
			errs = append(errs, err)
			if o.GroupVersionKind().Group == "admissionregistration.k8s.io" {
				policiesFailed = true
			}
		}
	}
	for _, s := range []struct {
		gvr  schema.GroupVersionResource
		objs []*unstructured.Unstructured
	}{
		{flavorGVR, d.Flavors},
		{clusterQueueGVR, d.ClusterQueues},
		{namespaceGVR, d.Namespaces},
	} {
		for _, o := range s.objs {
			if err := apply(ctx, dyn, s.gvr, o); err != nil {
				return err
			}
		}
	}
	for _, o := range d.Namespaced {
		if policiesFailed && o.GetKind() == "RoleBinding" {
			continue
		}
		if err := applyKind(ctx, dyn, o); err != nil {
			return err
		}
	}
	for _, o := range d.LocalQueues {
		if err := apply(ctx, dyn, localQueueGVR, o); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

func applyKind(ctx context.Context, dyn dynamic.Interface, o *unstructured.Unstructured) error {
	gvr, err := gvrOf(o)
	if err != nil {
		return err
	}
	if gvr == runtimeClassGVR {
		if err := replaceStaleRuntimeClass(ctx, dyn, o); err != nil {
			return err
		}
	}
	return apply(ctx, dyn, gvr, o)
}

// replaceStaleRuntimeClass deletes the RuntimeClass when its handler differs
// from o's, as the API server refuses to change it in place.
func replaceStaleRuntimeClass(ctx context.Context, dyn dynamic.Interface, o *unstructured.Unstructured) error {
	cur, err := dyn.Resource(runtimeClassGVR).Get(ctx, o.GetName(), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get runtimeclass %s: %w", o.GetName(), err)
	}
	if cur.Object["handler"] == o.Object["handler"] {
		return nil
	}
	err = dyn.Resource(runtimeClassGVR).Delete(ctx, o.GetName(), metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete runtimeclass %s: %w", o.GetName(), err)
	}
	return nil
}
