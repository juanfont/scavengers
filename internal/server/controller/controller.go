package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	listerscoordinationv1 "k8s.io/client-go/listers/coordination/v1"
	listerscorev1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"

	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

const (
	// TaintHeld keeps new pods off a joined node that does not lend.
	TaintHeld = "scav.dev/held"

	// AnnotationMachine and AnnotationOwner name a bound Node's machine and
	// its owner.
	AnnotationMachine = "scav.dev/machine"
	AnnotationOwner   = "scav.dev/owner"

	// DefaultInterval is how often the controller reconciles without a report.
	DefaultInterval = 2 * time.Second

	// reportInterval is the agents' report interval. The server is not told
	// it, so this is the agent's default.
	reportInterval = 5 * time.Second
	// warmup is how long after a start the controller changes nothing, so
	// agents have reported before quota or taints follow their reports.
	warmup = max(15*time.Second, 3*reportInterval)

	// reapplyEvery is how often the Kueue objects are applied when they have
	// not changed, to put back what someone else changed.
	reapplyEvery = 5 * time.Minute

	// minGap is the shortest time between two reconciles a report starts.
	minGap = 250 * time.Millisecond

	leaseNamespace = "kube-node-lease"
	resync         = 30 * time.Second
)

// Reports are the agents' last reports. agentapi.Status implements it.
type Reports interface {
	Get(incarnationID string) (agentapi.Seen, bool)
	Started() time.Time
	Changed() <-chan struct{}
}

// Store is the part of enrol.Store the controller reads.
type Store interface {
	IncarnationByNode(ctx context.Context, name string) (enrol.Incarnation, error)
	Machine(ctx context.Context, id string) (enrol.Machine, error)
}

// Controller sets each team's Kueue quota from the machines that lend, holds
// the nodes that do not, and names each bound node's machine and owner.
type Controller struct {
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	Store   Store
	Reports Reports
	Teams   []types.Team
	Classes []string
	// RuntimeHandler is the handler of the RuntimeClass tenant pods run under.
	RuntimeHandler string
	// EgressCIDRs are the ranges tenant pods may reach besides DNS.
	EgressCIDRs []netip.Prefix
	// Slots is the CPU and memory of one GPU, by class. Tenant Jobs must fit.
	Slots map[string]types.Slot
	// HoldFunc says whether every team queue is held. Nil means never.
	HoldFunc func(ctx context.Context) (bool, error)
	// Now is time.Now when nil.
	Now func() time.Time
	// Interval is DefaultInterval when zero.
	Interval time.Duration
	Logger   *zerolog.Logger

	// reconciled, when set, is called after each pass. Tests use it.
	reconciled func()

	nodes  listerscorev1.NodeLister
	leases listerscoordinationv1.LeaseLister

	hold bool
	// holdKnown is set once a hold read succeeded. Until then nothing is
	// applied, so a hold set before a restart is never lifted.
	holdKnown bool
	// missing holds the nodes already logged as missing their machine.
	missing   map[string]bool
	lastHash  [sha256.Size]byte
	lastApply time.Time

	viewsMu sync.Mutex
	// shown is the last pass's View of each machine, nil before the first.
	shown map[string]View
}

// View is what the portal shows of one machine, as of the controller's last
// pass.
type View struct {
	Node      string
	Phase     string
	Holds     []string
	AdminHold bool
	// LastReport is zero when the machine has not reported since the server
	// started.
	LastReport time.Time
	Lending    bool
	// Reason says why the machine does not lend, empty while it does.
	Reason string

	active bool
}

// Views returns the last pass's View of each machine with a bound node, by
// machine ID. It is nil before the first pass. During the warm-up no machine
// lends and the reason is "warming up". The map is the caller's.
func (c *Controller) Views() map[string]View {
	c.viewsMu.Lock()
	defer c.viewsMu.Unlock()
	if c.shown == nil {
		return nil
	}
	out := make(map[string]View, len(c.shown))
	for k, v := range c.shown {
		v.Holds = slices.Clone(v.Holds)
		out[k] = v
	}
	return out
}

// publish keeps the views for Views. A machine with more than one bound node
// shows the one of its active install.
func (c *Controller) publish(views []MachineView, now time.Time, warming bool) {
	shown := make(map[string]View, len(views))
	for _, mv := range views {
		lends, reason := Lending(mv, now)
		if warming {
			lends, reason = false, "warming up"
		}
		v := View{
			Node:       mv.Node,
			Phase:      mv.Phase,
			Holds:      slices.Clone(mv.Holds),
			AdminHold:  mv.AdminHold,
			LastReport: mv.ReportAt,
			Lending:    lends,
			Reason:     reason,
			active:     mv.IncarnationState == enrol.StateActive,
		}
		if prev, ok := shown[mv.MachineID]; ok && prev.active && !v.active {
			continue
		}
		shown[mv.MachineID] = v
	}
	c.viewsMu.Lock()
	c.shown = shown
	c.viewsMu.Unlock()
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Controller) logger() zerolog.Logger {
	l := log.Logger
	if c.Logger != nil {
		l = *c.Logger
	}
	return l.With().Str("component", "controller").Logger()
}

// Run reconciles at start, every Interval and after reports, until ctx is
// done. Reports that arrive during a pass make one more pass.
func (c *Controller) Run(ctx context.Context) error {
	logger := c.logger()
	interval := c.Interval
	if interval == 0 {
		interval = DefaultInterval
	}

	factory := informers.NewSharedInformerFactory(c.Kube, resync)
	nodes := factory.Core().V1().Nodes()
	leaseFactory := informers.NewSharedInformerFactoryWithOptions(c.Kube, resync,
		informers.WithNamespace(leaseNamespace))
	leases := leaseFactory.Coordination().V1().Leases()
	nodeInformer, leaseInformer := nodes.Informer(), leases.Informer()
	factory.Start(ctx.Done())
	leaseFactory.Start(ctx.Done())
	defer factory.Shutdown()
	defer leaseFactory.Shutdown()
	if !cache.WaitForCacheSync(ctx.Done(), nodeInformer.HasSynced, leaseInformer.HasSynced) {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("node and lease caches did not sync")
	}
	c.nodes, c.leases = nodes.Lister(), leases.Lister()

	t := time.NewTicker(interval)
	defer t.Stop()
	var last time.Time
	for {
		if err := c.reconcile(ctx); err != nil && ctx.Err() == nil {
			logger.Error().Err(err).Msg("Reconciling")
		}
		last = time.Now()
		if c.reconciled != nil {
			c.reconciled()
		}

		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-c.Reports.Changed():
			// Many agents report every few seconds. Space the passes they
			// start, and let one pass stand for every report until then.
			if wait := minGap - time.Since(last); wait > 0 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(wait):
				}
			}
			select {
			case <-c.Reports.Changed():
			default:
			}
		}
	}
}

// reconcile makes one pass. During the warm-up it changes nothing but the
// views. A store error changes nothing, so a failed read never drops quota.
func (c *Controller) reconcile(ctx context.Context) error {
	now := c.now()
	warming := now.Before(c.Reports.Started().Add(warmup))
	// Reclaimed Workloads go back on even while warming, so one switched off
	// just before a restart is never left off.
	var requeueErr error
	if c.Dynamic != nil {
		teams := make([]string, len(c.Teams))
		for i, t := range c.Teams {
			teams[i] = t.Name
		}
		requeueErr = reactivateReclaimed(ctx, c.Dynamic, teams, now)
	}
	views, err := c.views(ctx)
	if err != nil {
		return errors.Join(err, requeueErr)
	}
	c.publish(views, now, warming)
	if warming {
		return requeueErr
	}

	errs := []error{requeueErr}
	if err := c.applyKueue(ctx, QuotaFrom(views, now), now); err != nil {
		errs = append(errs, err)
	}
	for _, v := range views {
		if v.IncarnationState != enrol.StateActive || v.Retired {
			continue
		}
		lends, _ := Lending(v, now)
		if err := c.setHeld(ctx, v.Node, !lends); err != nil {
			errs = append(errs, err)
		}
		if err := c.annotate(ctx, v); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// views builds a MachineView for every Node bound to an incarnation. The
// incarnation and machine are read from the store, as a report's copy can be
// out of date.
func (c *Controller) views(ctx context.Context) ([]MachineView, error) {
	nodes, err := c.nodes.List(labels.Everything())
	if err != nil {
		return nil, fmt.Errorf("listing nodes: %w", err)
	}
	slices.SortFunc(nodes, func(a, b *corev1.Node) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	var views []MachineView
	for _, node := range nodes {
		inc, err := c.Store.IncarnationByNode(ctx, node.Name)
		if errors.Is(err, enrol.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("looking up the incarnation of %s: %w", node.Name, err)
		}
		m, err := c.Store.Machine(ctx, inc.MachineID)
		if errors.Is(err, enrol.ErrNotFound) {
			// The incarnation names a machine the store does not have. Leave
			// the node alone and out of quota.
			if !c.missing[node.Name] {
				if c.missing == nil {
					c.missing = map[string]bool{}
				}
				c.missing[node.Name] = true
				logger := c.logger()
				logger.Error().Str("node", node.Name).Str("machine", inc.MachineID).
					Msg("Node's machine is missing. Leaving the node alone")
			}
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("looking up machine %s: %w", inc.MachineID, err)
		}

		v := MachineView{
			Node:             node.Name,
			MachineID:        m.ID,
			Owner:            m.OwnerEmail,
			Team:             m.Team,
			Class:            inc.Class,
			TeamKnown:        slices.ContainsFunc(c.Teams, func(t types.Team) bool { return t.Name == m.Team }),
			ClassKnown:       slices.Contains(c.Classes, inc.Class),
			IncarnationState: inc.State,
			Approved:         inc.ApprovedAt != nil,
			Retired:          inc.MachineRetired || m.RetiredAt != nil,
			AdminHold:        m.AdminHold,
			NodeFound:        true,
			NodeReady:        ready(node),
			Allocatable:      node.Status.Allocatable,
		}
		if seen, ok := c.Reports.Get(inc.ID); ok {
			v.Phase, v.Holds, v.ReportAt, v.GPUs = seen.Report.Phase, seen.Report.Holds, seen.At, seen.Report.GPUs
		}
		lease, err := c.leases.Leases(leaseNamespace).Get(node.Name)
		switch {
		case err == nil:
			if lease.Spec.RenewTime != nil {
				v.LeaseRenewed = lease.Spec.RenewTime.Time
			}
		case !apierrors.IsNotFound(err):
			return nil, fmt.Errorf("reading the lease of %s: %w", node.Name, err)
		}
		views = append(views, v)
	}
	return views, nil
}

func ready(node *corev1.Node) bool {
	for _, c := range node.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// applyKueue applies the Kueue objects when they differ from the last applied
// ones, and every reapplyEvery anyway. It applies nothing until the global hold
// has been read once.
func (c *Controller) applyKueue(ctx context.Context, quota Quota, now time.Time) error {
	if c.HoldFunc == nil {
		c.hold, c.holdKnown = false, true
	} else {
		hold, err := c.HoldFunc(ctx)
		if err != nil {
			logger := c.logger()
			logger.Error().Err(err).Bool("hold", c.hold).Msg("Reading the global hold. Keeping the last value")
		} else {
			c.hold, c.holdKnown = hold, true
		}
	}
	if !c.holdKnown {
		// The read error is logged above.
		return nil
	}
	d := KueueObjects(c.Teams, c.Classes, quota, c.hold)
	d.Cluster, d.Namespaced = TenancyObjects(c.Teams, c.RuntimeHandler, c.EgressCIDRs)
	d.Cluster = append(d.Cluster, PolicyObjects(c.Slots)...)
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(data)
	if hash == c.lastHash && now.Sub(c.lastApply) < reapplyEvery {
		return nil
	}
	if err := ApplyKueue(ctx, c.Dynamic, d); err != nil {
		return err
	}
	// Queues of teams removed from the config would keep their last quota
	// in the cohort, for the other teams to borrow.
	stale, err := StaleClusterQueues(ctx, c.Dynamic, c.Teams)
	if err != nil {
		return err
	}
	for _, cq := range stale {
		if err := apply(ctx, c.Dynamic, clusterQueueGVR, cq); err != nil {
			return err
		}
	}
	c.lastHash, c.lastApply = hash, now
	return nil
}

func isHeld(t corev1.Taint) bool { return t.Key == TaintHeld }

// setHeld adds or removes the held taint and leaves every other taint as it
// is. The kubelet owns the taints it registered with, so this updates the
// Node against its resource version and retries on a conflict.
func (c *Controller) setHeld(ctx context.Context, name string, held bool) error {
	cached, err := c.nodes.Get(name)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(cached.Spec.Taints, isHeld) == held {
		return nil
	}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		n, err := c.Kube.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if slices.ContainsFunc(n.Spec.Taints, isHeld) == held {
			return nil
		}
		if held {
			n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{
				Key: TaintHeld, Value: "true", Effect: corev1.TaintEffectNoSchedule,
			})
		} else {
			n.Spec.Taints = slices.DeleteFunc(n.Spec.Taints, isHeld)
		}
		_, err = c.Kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{FieldManager: fieldManager})
		return err
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("setting the held taint on %s: %w", name, err)
	}
	logger := c.logger()
	logger.Info().Str("node", name).Bool("held", held).Msg("Set the held taint")
	return nil
}

// annotate names the machine and owner on a bound Node, when they differ.
func (c *Controller) annotate(ctx context.Context, v MachineView) error {
	cached, err := c.nodes.Get(v.Node)
	if err != nil {
		return err
	}
	want := map[string]string{AnnotationMachine: v.MachineID, AnnotationOwner: v.Owner}
	same := true
	for k, val := range want {
		if cached.Annotations[k] != val {
			same = false
		}
	}
	if same {
		return nil
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": want}})
	if err != nil {
		return err
	}
	_, err = c.Kube.CoreV1().Nodes().Patch(ctx, v.Node, k8stypes.MergePatchType, patch,
		metav1.PatchOptions{FieldManager: fieldManager})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("annotating %s: %w", v.Node, err)
	}
	return nil
}
