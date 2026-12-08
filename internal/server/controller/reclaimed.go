package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
)

const (
	// ReclaimedCondition is the pod condition a Job's podFailurePolicy ignores.
	ReclaimedCondition corev1.PodConditionType = "scav.dev/Reclaimed"

	reclaimedReason  = "Reclaimed"
	reclaimedMessage = "reclaimed by the machine's owner"

	// reclaimWindow bounds one OnReclaim call. It is the window the Kueue spike measured.
	reclaimWindow = time.Second
	// reclaimFanout is how many pods are patched at once.
	reclaimFanout = 8
)

// OnReclaim returns the callback the agent API runs before it answers a report that
// names reclaimed pods. It marks them within one second, and stops when ctx,
// the request's context, ends. Only pods in the namespaces of teams are marked.
// Then, outside the request, it switches off the Workloads of their Jobs so Kueue
// requeues them without backoff. dyn may be nil, which skips that step.
func OnReclaim(client kubernetes.Interface, dyn dynamic.Interface, teams []string) func(context.Context, agentapi.Seen) {
	return func(ctx context.Context, seen agentapi.Seen) {
		if len(seen.Report.Reclaimed) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(ctx, reclaimWindow)
		defer cancel()
		_, jobs, err := markAll(ctx, client, seen.Incarnation.NodeName, teams, seen.Report.Reclaimed, seen.At)
		if err != nil {
			log.Warn().Err(err).Str("node", seen.Incarnation.NodeName).Msg("marking reclaimed pods failed")
		}
		if dyn == nil || len(jobs) == 0 {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), deactivateWindow)
			defer cancel()
			if err := deactivateReclaimed(ctx, dyn, jobs, time.Now()); err != nil {
				log.Warn().Err(err).Str("node", seen.Incarnation.NodeName).Msg("requeueing reclaimed workloads failed")
			}
		}()
	}
}

// MarkReclaimed patches the Reclaimed condition onto each pod that is on node, has
// the reported UID and is in the namespace of one of teams. It returns how many it patched. A pod that already has the
// condition is not patched again, because the agent repeats the list.
func MarkReclaimed(ctx context.Context, client kubernetes.Interface, node string, teams []string, pods []joinproto.PodRef) (int, error) {
	return markReclaimed(ctx, client, node, teams, pods, time.Now())
}

func markReclaimed(ctx context.Context, client kubernetes.Interface, node string, teams []string, pods []joinproto.PodRef, at time.Time) (int, error) {
	n, _, err := markAll(ctx, client, node, teams, pods, at)
	return n, err
}

// markReclaimedJobs is markAll for tests that only want the Jobs.
func markReclaimedJobs(ctx context.Context, client kubernetes.Interface, node string, teams []string, pods []joinproto.PodRef, at time.Time) ([]jobRef, error) {
	_, jobs, err := markAll(ctx, client, node, teams, pods, at)
	return jobs, err
}

// markAll marks each reclaimed pod and returns how many it marked and the Jobs
// that own the pods it found, marked now or before.
func markAll(ctx context.Context, client kubernetes.Interface, node string, teams []string, pods []joinproto.PodRef, at time.Time) (int, []jobRef, error) {
	var (
		marked atomic.Int64
		mu     sync.Mutex
		errs   []error
		jobs   []jobRef
		wg     sync.WaitGroup
		sem    = make(chan struct{}, reclaimFanout)
	)
	for _, ref := range pods {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			done, job, err := markPod(ctx, client, node, teams, ref, at)
			mu.Lock()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", ref.Namespace, ref.Name, err))
			}
			if job != nil && !slices.Contains(jobs, *job) {
				jobs = append(jobs, *job)
			}
			mu.Unlock()
			if done {
				marked.Add(1)
			}
		}()
	}
	wg.Wait()
	return int(marked.Load()), jobs, errors.Join(errs...)
}

func markPod(ctx context.Context, client kubernetes.Interface, node string, teams []string, ref joinproto.PodRef, at time.Time) (bool, *jobRef, error) {
	l := log.With().Str("node", node).Str("pod", ref.Namespace+"/"+ref.Name).Logger()
	// An agent only ever reports tenant pods. One outside every team's
	// namespace is a faulty or hostile agent, and is never marked.
	if !slices.Contains(teams, ref.Namespace) {
		l.Warn().Msg("reclaimed pod is not in a team namespace, not marked")
		return false, nil, nil
	}
	if ref.UID == "" {
		l.Debug().Msg("reclaimed pod has no uid, skipped")
		return false, nil, nil
	}
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	pod, err := client.CoreV1().Pods(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		l.Debug().Msg("reclaimed pod not found, skipped")
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	if string(pod.UID) != ref.UID {
		l.Debug().Msg("reclaimed pod has another uid, skipped")
		return false, nil, nil
	}
	if pod.Spec.NodeName != node {
		l.Debug().Str("bound_to", pod.Spec.NodeName).Msg("reclaimed pod is on another node, skipped")
		return false, nil, nil
	}
	job := ownerJob(pod)
	// Without the tracking finalizer the Job controller never counts the pod,
	// so it neither uses a retry nor backs off before the replacement. This
	// goes first, because the Job controller counts the pod once kubelet
	// reports it failed.
	if err := dropJobFinalizer(ctx, client, pod); err != nil {
		l.Warn().Err(err).Msg("removing the job tracking finalizer failed")
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == ReclaimedCondition && c.Status == corev1.ConditionTrue {
			l.Debug().Msg("reclaimed pod already marked, skipped")
			return false, job, nil
		}
	}
	// A strategic merge patch merges status.conditions by type, so the other
	// conditions stay. The UID precondition keeps a recreated pod of the same name safe.
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"uid": pod.UID},
		"status": map[string]any{"conditions": []corev1.PodCondition{{
			Type:               ReclaimedCondition,
			Status:             corev1.ConditionTrue,
			Reason:             reclaimedReason,
			Message:            reclaimedMessage,
			LastTransitionTime: metav1.Now(),
		}}},
	})
	if err != nil {
		return false, nil, err
	}
	_, err = client.CoreV1().Pods(ref.Namespace).Patch(ctx, ref.Name, k8stypes.StrategicMergePatchType, patch, metav1.PatchOptions{}, "status")
	if apierrors.IsNotFound(err) {
		l.Debug().Msg("reclaimed pod gone, skipped")
		return false, job, nil
	}
	if err != nil {
		return false, nil, err
	}
	l.Info().Dur("since_report", time.Since(at)).Msg("marked reclaimed pod")
	return true, job, nil
}
