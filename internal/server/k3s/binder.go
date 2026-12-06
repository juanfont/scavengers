package k3s

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	applycorev1 "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	listerscorev1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
)

const (
	// LabelGPUClass and LabelMachine are the placement labels. The kubelet may not
	// set labels under node-restriction.kubernetes.io/, so only the server can.
	LabelGPUClass = "node-restriction.kubernetes.io/scav-gpu-class"
	LabelMachine  = "node-restriction.kubernetes.io/scav-machine"

	// TaintPending keeps pods off a node until its incarnation is approved.
	// The kubelet registers with it, from the k3s config scav join writes.
	TaintPending = joinproto.PendingTaint

	// FieldManager owns what the server applies to a Node.
	FieldManager = "scav-server"

	// DefaultResync is how often the Node informer replays its cache.
	DefaultResync = 30 * time.Second
	// DefaultPollInterval is how often every known Node is looked at again, so an
	// approval made from another process lands without a Node event.
	DefaultPollInterval = 5 * time.Second
)

// Incarnations is the part of enrol.Store the Binder reads and writes.
type Incarnations interface {
	IncarnationByNode(ctx context.Context, name string) (enrol.Incarnation, error)
	ClearBootstrapToken(ctx context.Context, incarnationID string) error
}

// TokenDeleter deletes k3s bootstrap tokens. Tokens implements it.
type TokenDeleter interface {
	DeleteBootstrapToken(ctx context.Context, id string) error
}

// Binder watches Nodes and binds each to its incarnation:
//   - pending: left alone, unlabelled, until an admin approves it;
//   - active: pod range set if empty, placement labels applied, the pending
//     taint removed, then the bootstrap token deleted;
//   - retired: the Node is deleted;
//   - unknown to the server: left alone.
type Binder struct {
	Client kubernetes.Interface
	Store  Incarnations
	Tokens TokenDeleter
	// Resync is the informer's resync period, DefaultResync when zero.
	Resync time.Duration
	// PollInterval is how often every Node is looked at again, DefaultPollInterval
	// when zero.
	PollInterval time.Duration
	Logger       *zerolog.Logger

	// reconciled, when set, is called after each pass over a Node. Tests use it.
	reconciled func(name string)

	mu     sync.Mutex
	queue  workqueue.TypedRateLimitingInterface[string]
	lister listerscorev1.NodeLister
	warned map[string]string // node name to the foreign pod range already logged
}

// Kick looks at every Node again now. Call it after an approval. It does nothing
// before Run has synced.
func (b *Binder) Kick() {
	b.mu.Lock()
	q, l := b.queue, b.lister
	b.mu.Unlock()
	if q != nil && l != nil {
		enqueueAll(q, l)
	}
}

func enqueueAll(q workqueue.TypedRateLimitingInterface[string], l listerscorev1.NodeLister) {
	nodes, err := l.List(labels.Everything())
	if err != nil {
		return
	}
	for _, n := range nodes {
		q.Add(n.Name)
	}
}

// Run watches Nodes until ctx is done.
func (b *Binder) Run(ctx context.Context) error {
	logger := log.Logger
	if b.Logger != nil {
		logger = *b.Logger
	}
	logger = logger.With().Str("component", "binder").Logger()

	resync := b.Resync
	if resync == 0 {
		resync = DefaultResync
	}
	poll := b.PollInterval
	if poll == 0 {
		poll = DefaultPollInterval
	}

	factory := informers.NewSharedInformerFactory(b.Client, resync)
	nodes := factory.Core().V1().Nodes()
	informer := nodes.Informer()
	lister := nodes.Lister()

	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.DefaultTypedControllerRateLimiter[string](),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: "scav-binder"})
	defer queue.ShutDown()

	enqueue := func(obj any) {
		if n, ok := obj.(*corev1.Node); ok {
			queue.Add(n.Name)
		}
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueue,
		UpdateFunc: func(_, obj any) { enqueue(obj) },
	}); err != nil {
		return fmt.Errorf("watching nodes: %w", err)
	}

	factory.Start(ctx.Done())
	defer factory.Shutdown()
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("node cache did not sync")
	}

	b.mu.Lock()
	b.queue, b.lister, b.warned = queue, lister, map[string]string{}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.queue, b.lister = nil, nil
		b.mu.Unlock()
	}()

	go func() {
		t := time.NewTicker(poll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				queue.ShutDown()
				return
			case <-t.C:
				enqueueAll(queue, lister)
			}
		}
	}()

	for {
		name, shutdown := queue.Get()
		if shutdown {
			return nil
		}
		err := b.reconcile(ctx, logger, lister, name)
		if err != nil && ctx.Err() == nil {
			logger.Error().Err(err).Str("node", name).Msg("Binding node")
			queue.AddRateLimited(name)
		} else {
			queue.Forget(name)
		}
		queue.Done(name)
		if b.reconciled != nil {
			b.reconciled(name)
		}
	}
}

func (b *Binder) reconcile(ctx context.Context, logger zerolog.Logger, lister listerscorev1.NodeLister, name string) error {
	node, err := lister.Get(name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}

	inc, err := b.Store.IncarnationByNode(ctx, name)
	if errors.Is(err, enrol.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("looking up incarnation: %w", err)
	}

	state := inc.State
	if inc.MachineRetired {
		// Defence in depth: a retired machine's installs are all retired.
		state = enrol.StateRetired
	}
	switch state {
	case enrol.StateRetired:
		err := b.Client.CoreV1().Nodes().Delete(ctx, name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &node.UID},
		})
		switch {
		case err == nil:
			logger.Info().Str("node", name).Msg("Deleted the node of a retired incarnation")
		case !apierrors.IsNotFound(err):
			return fmt.Errorf("deleting retired node: %w", err)
		}
		return nil
	case enrol.StateActive:
		return b.bind(ctx, logger, node, inc)
	default:
		return nil
	}
}

// bind sets the pod range, applies the placement labels and deletes the bootstrap
// token of an approved incarnation's node.
func (b *Binder) bind(ctx context.Context, logger zerolog.Logger, node *corev1.Node, inc enrol.Incarnation) error {
	if node.Spec.PodCIDR != "" && node.Spec.PodCIDR != inc.PodCIDR {
		// podCIDR is immutable once set. Labelling would let tenants run on a node
		// whose pods take addresses outside its range; an admin has to sort it out.
		b.mu.Lock()
		seen := b.warned[node.Name] == node.Spec.PodCIDR
		b.warned[node.Name] = node.Spec.PodCIDR
		b.mu.Unlock()
		if !seen {
			logger.Error().Str("node", node.Name).Str("pod_cidr", node.Spec.PodCIDR).
				Str("want_pod_cidr", inc.PodCIDR).
				Msg("Node already has another pod range. Not labelling it. Delete the node so it registers again")
		}
		return nil
	}

	want := map[string]string{LabelGPUClass: inc.Class, LabelMachine: inc.MachineID}
	if !placed(node, want, inc.PodCIDR) {
		// The pod range is empty or already inc.PodCIDR here. Every apply carries
		// it: once scav-server owns it, an apply without it would ask the API
		// server to remove an immutable field, and be refused.
		cfg := applycorev1.Node(node.Name).
			WithLabels(want).
			WithSpec(applycorev1.NodeSpec().WithPodCIDR(inc.PodCIDR).WithPodCIDRs(inc.PodCIDR))
		if _, err := b.Client.CoreV1().Nodes().Apply(ctx, cfg, metav1.ApplyOptions{FieldManager: FieldManager, Force: true}); err != nil {
			return fmt.Errorf("applying placement labels: %w", err)
		}
		logger.Info().Str("node", node.Name).Str("machine", inc.MachineID).Str("class", inc.Class).
			Str("pod_cidr", inc.PodCIDR).Msg("Labelled approved node")
	}

	if err := b.untaint(ctx, logger, node); err != nil {
		return err
	}

	if inc.BootstrapTokenID != "" {
		if err := b.Tokens.DeleteBootstrapToken(ctx, inc.BootstrapTokenID); err != nil {
			return err
		}
		if err := b.Store.ClearBootstrapToken(ctx, inc.ID); err != nil {
			return fmt.Errorf("forgetting bootstrap token: %w", err)
		}
	}
	return nil
}

// untaint removes the pending taint from an approved node. The kubelet owns
// the taints it registered with, so an apply cannot remove one; an update
// against the node's resource version does, and a conflict is retried.
func (b *Binder) untaint(ctx context.Context, logger zerolog.Logger, node *corev1.Node) error {
	if !slices.ContainsFunc(node.Spec.Taints, isPending) {
		return nil
	}
	n, err := b.Client.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading node to remove the pending taint: %w", err)
	}
	if !slices.ContainsFunc(n.Spec.Taints, isPending) {
		return nil
	}
	n.Spec.Taints = slices.DeleteFunc(n.Spec.Taints, isPending)
	if _, err := b.Client.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{FieldManager: FieldManager}); err != nil {
		return fmt.Errorf("removing the pending taint: %w", err)
	}
	logger.Info().Str("node", node.Name).Msg("Removed the pending taint from approved node")
	return nil
}

func isPending(t corev1.Taint) bool { return t.Key == TaintPending }

// placed reports whether node already carries the labels and pod range.
func placed(node *corev1.Node, want map[string]string, cidr string) bool {
	for k, v := range want {
		if node.Labels[k] != v {
			return false
		}
	}
	return node.Spec.PodCIDR == cidr
}
