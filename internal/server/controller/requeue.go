package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// A reclaim must not make Kubernetes or Kueue wait longer before the Job's next
// pod. spike/requeue/FINDINGS.md has the measurements behind this file.

const (
	// jobTrackingFinalizer is the finalizer the Job controller counts pods by.
	jobTrackingFinalizer = "batch.kubernetes.io/job-tracking"

	// RequeueAnnotation marks a Workload the controller switched off after a
	// reclaim. Its value is when, in RFC 3339. Only marked Workloads are ever
	// switched back on.
	RequeueAnnotation = "scav.dev/reclaim-requeue"

	// deactivateWindow bounds switching off the Workloads of one report.
	deactivateWindow = 10 * time.Second
	// requeueTimeout is how long a marked Workload waits for Kueue's eviction
	// before it is switched back on anyway.
	requeueTimeout = 30 * time.Second
)

var workloadGVR = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "workloads"}

// jobRef names the Job that owns a reclaimed pod.
type jobRef struct {
	Namespace string
	UID       k8stypes.UID
}

func ownerJob(pod *corev1.Pod) *jobRef {
	for _, o := range pod.OwnerReferences {
		if o.Kind == "Job" && o.Controller != nil && *o.Controller {
			return &jobRef{Namespace: pod.Namespace, UID: o.UID}
		}
	}
	return nil
}

// dropJobFinalizer removes the Job tracking finalizer from pod. The JSON patch
// tests the UID and the finalizer's position, so it never touches a recreated
// pod or the wrong entry.
func dropJobFinalizer(ctx context.Context, client kubernetes.Interface, pod *corev1.Pod) error {
	i := -1
	for j, f := range pod.Finalizers {
		if f == jobTrackingFinalizer {
			i = j
		}
	}
	if i < 0 {
		return nil
	}
	path := fmt.Sprintf("/metadata/finalizers/%d", i)
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": pod.UID},
		{"op": "test", "path": path, "value": jobTrackingFinalizer},
		{"op": "remove", "path": path},
	})
	if err != nil {
		return err
	}
	_, err = client.CoreV1().Pods(pod.Namespace).Patch(ctx, pod.Name, k8stypes.JSONPatchType, patch, metav1.PatchOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// deactivateReclaimed marks and switches off the Workload of each Job. Kueue
// then suspends the Job and frees its quota at once, and reactivateReclaimed
// switches it back on, which requeues it without Kueue's backoff. A Workload
// already switched off is left alone, since an admin or Kueue did that.
func deactivateReclaimed(ctx context.Context, dyn dynamic.Interface, jobs []jobRef, now time.Time) error {
	var errs []error
	for _, j := range jobs {
		w, err := workloadOf(ctx, dyn, j)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if w == nil {
			continue
		}
		if on, found, _ := unstructured.NestedBool(w.Object, "spec", "active"); found && !on {
			continue
		}
		patch, err := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"resourceVersion": w.GetResourceVersion(),
				"annotations":     map[string]any{RequeueAnnotation: now.UTC().Format(time.RFC3339)},
			},
			"spec": map[string]any{"active": false},
		})
		if err != nil {
			return err
		}
		if _, err := dyn.Resource(workloadGVR).Namespace(j.Namespace).Patch(ctx, w.GetName(), k8stypes.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			errs = append(errs, fmt.Errorf("%s/%s: %w", j.Namespace, w.GetName(), err))
			continue
		}
		log.Info().Str("workload", j.Namespace+"/"+w.GetName()).Msg("switched off reclaimed workload to requeue it")
	}
	return errors.Join(errs...)
}

func workloadOf(ctx context.Context, dyn dynamic.Interface, j jobRef) (*unstructured.Unstructured, error) {
	list, err := dyn.Resource(workloadGVR).Namespace(j.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for i := range list.Items {
		for _, o := range list.Items[i].GetOwnerReferences() {
			if o.UID == j.UID {
				return &list.Items[i], nil
			}
		}
	}
	return nil, nil
}

// reactivateReclaimed switches back on every marked Workload in the teams'
// namespaces once Kueue has evicted it, or after requeueTimeout, and drops the
// mark. It runs on every pass, so a restart in between loses nothing.
func reactivateReclaimed(ctx context.Context, dyn dynamic.Interface, teams []string, now time.Time) error {
	var errs []error
	for _, ns := range teams {
		list, err := dyn.Resource(workloadGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i := range list.Items {
			w := &list.Items[i]
			at, marked := w.GetAnnotations()[RequeueAnnotation]
			if !marked {
				continue
			}
			on, _, _ := unstructured.NestedBool(w.Object, "spec", "active")
			since, err := time.Parse(time.RFC3339, at)
			due := err != nil || now.Sub(since) >= requeueTimeout || deactivated(w)
			if !on && !due {
				continue
			}
			spec := map[string]any{"active": true}
			patch, err := json.Marshal(map[string]any{
				"metadata": map[string]any{"annotations": map[string]any{RequeueAnnotation: nil}},
				"spec":     spec,
			})
			if err != nil {
				return err
			}
			if _, err := dyn.Resource(workloadGVR).Namespace(ns).Patch(ctx, w.GetName(), k8stypes.MergePatchType, patch, metav1.PatchOptions{}); err != nil && !apierrors.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("%s/%s: %w", ns, w.GetName(), err))
				continue
			}
			if !on {
				log.Info().Str("workload", ns+"/"+w.GetName()).Msg("switched reclaimed workload back on")
			}
		}
	}
	return errors.Join(errs...)
}

// deactivated says whether Kueue has evicted w because it was switched off.
func deactivated(w *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(w.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if ok && m["type"] == "Evicted" && m["status"] == "True" && m["reason"] == "Deactivated" {
			return true
		}
	}
	return false
}
