package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/version"
)

// livePodsTimeout bounds the pod list behind each answer.
const livePodsTimeout = time.Second

// MachineReader reads one machine. enrol.Store implements it.
type MachineReader interface {
	Machine(ctx context.Context, id string) (enrol.Machine, error)
}

// Answers answers each report with the machine's admin hold and the pods
// bound to its node. A machine that cannot be read is an error, so an admin
// hold is never answered as cleared by mistake. When an admin asked the
// machine to run rel's version and the report is from an older one, the
// answer offers rel. rel may be nil.
//
// The pods come from a direct List with a field selector on spec.nodeName,
// across all namespaces, bounded by livePodsTimeout. A pod informer would
// hold every pod in the cluster to answer one node, every 5 s per agent.
func Answers(store MachineReader, kube kubernetes.Interface, rel *agentapi.Release) agentapi.AnswerFunc {
	return func(ctx context.Context, seen agentapi.Seen) (joinproto.ReportAnswer, error) {
		m, err := store.Machine(ctx, seen.Incarnation.MachineID)
		if err != nil {
			return joinproto.ReportAnswer{}, fmt.Errorf("reading machine %s: %w", seen.Incarnation.MachineID, err)
		}
		ans := joinproto.ReportAnswer{
			AdminHold: m.AdminHold,
			AdminNote: m.AdminNote,
			LivePods:  livePods(ctx, kube, seen.Incarnation.NodeName),
		}
		if rel != nil && m.DesiredVersion == rel.Version && version.Compare(rel.Version, seen.Report.Version) > 0 {
			ans.Update = &joinproto.AgentUpdate{Version: rel.Version, SHA256: rel.SHA256}
		}
		return ans, nil
	}
}

// livePods returns the UIDs of the pods bound to node in every phase, a pod
// being deleted included, as it is still bound. It returns nil when the list
// fails, so the agent kills nothing.
func livePods(ctx context.Context, kube kubernetes.Interface, node string) []string {
	ctx, cancel := context.WithTimeout(ctx, livePodsTimeout)
	defer cancel()
	list, err := kube.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
	})
	if err != nil {
		log.Error().Err(err).Str("node", node).Str("component", "controller").Msg("Listing the pods bound to a node")
		return nil
	}
	uids := []string{}
	for _, p := range list.Items {
		if p.Spec.NodeName == node {
			uids = append(uids, string(p.UID))
		}
	}
	return uids
}
