package controller

import (
	"slices"
	"time"

	"github.com/juanfont/scavengers/internal/server/enrol"
	corev1 "k8s.io/api/core/v1"
)

const (
	// ReportFresh is how long a report counts. Agents report every 5 s.
	ReportFresh = 15 * time.Second
	// LeaseFresh is how recently the kubelet must have renewed its Lease.
	LeaseFresh = 40 * time.Second

	phaseLending = "lending"
	// holdUnreconciled is the hold the agent reports, with phase lending,
	// until it has reconciled after a long silence.
	holdUnreconciled = "unreconciled-work"
	resourceGPU      = corev1.ResourceName("nvidia.com/gpu")
)

// MachineView is what the controller knows of one bound Node at one moment.
type MachineView struct {
	Node      string
	MachineID string
	Owner     string
	Team      string
	Class     string
	// TeamKnown and ClassKnown say the team and class are in the config.
	TeamKnown  bool
	ClassKnown bool

	// IncarnationState is the incarnation's state in the store now, not when
	// it last reported.
	IncarnationState string
	Approved         bool
	// Retired is set once the machine is retired.
	Retired bool
	// AdminHold is set while an admin holds the machine.
	AdminHold bool

	// Phase, Holds and ReportAt come from the last report. ReportAt is zero
	// without one.
	Phase    string
	Holds    []string
	ReportAt time.Time

	NodeFound bool
	NodeReady bool
	// LeaseRenewed is zero when the node has no Lease.
	LeaseRenewed time.Time

	Allocatable corev1.ResourceList
	GPUs        int
}

// Lending reports whether a machine lends at now and, if not, why.
func Lending(m MachineView, now time.Time) (bool, string) {
	switch {
	case m.Retired || m.IncarnationState == enrol.StateRetired:
		return false, "retired"
	case m.IncarnationState != enrol.StateActive || !m.Approved:
		return false, "not approved"
	case m.Team == "":
		return false, "no team"
	case !m.TeamKnown:
		return false, "team not configured"
	case !m.ClassKnown:
		return false, "class not configured"
	case m.AdminHold:
		// The agent takes the machine back on its next answer. Quota does not
		// wait for that.
		return false, "admin hold"
	case m.ReportAt.IsZero() || now.Sub(m.ReportAt) > ReportFresh:
		return false, "no fresh report"
	case slices.Contains(m.Holds, holdUnreconciled):
		// Pods bound while the agent was silent may not be on the server's
		// list yet. Lending now could get them killed as orphans.
		return false, "unreconciled work"
	case m.Phase == "":
		return false, "unknown phase"
	case m.Phase != phaseLending:
		return false, m.Phase
	case !m.NodeFound:
		return false, "no node"
	case !m.NodeReady:
		return false, "node not ready"
	case m.LeaseRenewed.IsZero():
		return false, "no lease"
	case now.Sub(m.LeaseRenewed) > LeaseFresh:
		return false, "lease stale"
	}
	return true, ""
}

// QuotaFrom sums the GPUs and the Nodes' allocatable CPU and memory of the
// machines that lend at now, by team and class. A machine counts no more GPUs
// than its Node has allocatable, when the Node lists them.
func QuotaFrom(views []MachineView, now time.Time) Quota {
	q := Quota{}
	for _, v := range views {
		if ok, _ := Lending(v, now); !ok {
			continue
		}
		if q[v.Team] == nil {
			q[v.Team] = map[string]Amount{}
		}
		a := q[v.Team][v.Class]
		gpus := int64(v.GPUs)
		if alloc, ok := v.Allocatable[resourceGPU]; ok {
			gpus = min(gpus, alloc.Value())
		}
		a.GPUs += gpus
		if cpu, ok := v.Allocatable[corev1.ResourceCPU]; ok {
			a.CPU.Add(cpu)
		}
		if mem, ok := v.Allocatable[corev1.ResourceMemory]; ok {
			a.Memory.Add(mem)
		}
		q[v.Team][v.Class] = a
	}
	return q
}
