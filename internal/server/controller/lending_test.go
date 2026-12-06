package controller

import (
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/state"
	"github.com/juanfont/scavengers/internal/server/enrol"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// lendingView is a machine that lends at t0.
func lendingView() MachineView {
	return MachineView{
		Node:             "n1",
		MachineID:        "m1",
		Owner:            "ana@example.com",
		Team:             "team-a",
		Class:            "rtx4090-24g",
		TeamKnown:        true,
		ClassKnown:       true,
		IncarnationState: enrol.StateActive,
		Approved:         true,
		Phase:            "lending",
		ReportAt:         t0.Add(-5 * time.Second),
		NodeFound:        true,
		NodeReady:        true,
		LeaseRenewed:     t0.Add(-10 * time.Second),
		Allocatable: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("8"),
			corev1.ResourceMemory: resource.MustParse("16Gi"),
		},
		GPUs: 1,
	}
}

func TestLending(t *testing.T) {
	cases := []struct {
		name   string
		change func(*MachineView)
		lends  bool
		reason string
	}{
		{"lends", func(*MachineView) {}, true, ""},
		{"report at the edge", func(v *MachineView) { v.ReportAt = t0.Add(-15 * time.Second) }, true, ""},
		{"retired machine", func(v *MachineView) { v.Retired = true }, false, "retired"},
		{"retired incarnation", func(v *MachineView) { v.IncarnationState = enrol.StateRetired }, false, "retired"},
		{"pending", func(v *MachineView) { v.IncarnationState = enrol.StatePending; v.Approved = false }, false, "not approved"},
		{"active without approval", func(v *MachineView) { v.Approved = false }, false, "not approved"},
		{"no team", func(v *MachineView) { v.Team = ""; v.TeamKnown = false }, false, "no team"},
		{"team not configured", func(v *MachineView) { v.TeamKnown = false }, false, "team not configured"},
		{"class not configured", func(v *MachineView) { v.ClassKnown = false }, false, "class not configured"},
		{"admin hold", func(v *MachineView) { v.AdminHold = true }, false, "admin hold"},
		{"no report", func(v *MachineView) { v.ReportAt = time.Time{} }, false, "no fresh report"},
		{"stale report", func(v *MachineView) { v.ReportAt = t0.Add(-16 * time.Second) }, false, "no fresh report"},
		{"owner-held", func(v *MachineView) { v.Phase = "owner-held" }, false, "owner-held"},
		{"quarantined", func(v *MachineView) { v.Phase = "quarantined" }, false, "quarantined"},
		{"cooldown", func(v *MachineView) { v.Phase = "cooldown" }, false, "cooldown"},
		{"empty phase", func(v *MachineView) { v.Phase = "" }, false, "unknown phase"},
		{"unreconciled work", func(v *MachineView) { v.Holds = []string{"unreconciled-work"} }, false, "unreconciled work"},
		{"no node", func(v *MachineView) { v.NodeFound = false; v.NodeReady = false }, false, "no node"},
		{"node not ready", func(v *MachineView) { v.NodeReady = false }, false, "node not ready"},
		{"no lease", func(v *MachineView) { v.LeaseRenewed = time.Time{} }, false, "no lease"},
		{"lease stale", func(v *MachineView) { v.LeaseRenewed = t0.Add(-41 * time.Second) }, false, "lease stale"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := lendingView()
			c.change(&v)
			lends, reason := Lending(v, t0)
			if lends != c.lends || reason != c.reason {
				t.Fatalf("Lending = %v %q, want %v %q", lends, reason, c.lends, c.reason)
			}
		})
	}
}

func TestQuotaFrom(t *testing.T) {
	view := func(node, team, class string, gpus int, cpu, mem string) MachineView {
		v := lendingView()
		v.Node, v.Team, v.Class, v.GPUs = node, team, class, gpus
		v.Allocatable = corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse(cpu),
			corev1.ResourceMemory: resource.MustParse(mem),
		}
		return v
	}
	held := view("n4", "team-a", "rtx4090-24g", 4, "32", "64Gi")
	held.Phase = "owner-held"
	views := []MachineView{
		view("n1", "team-a", "rtx4090-24g", 1, "8", "16Gi"),
		view("n2", "team-a", "rtx4090-24g", 2, "4", "8Gi"),
		view("n3", "team-a", "a100-80g", 1, "16", "32Gi"),
		held,
		view("n5", "team-c", "a100-80g", 2, "2", "4Gi"),
	}
	q := QuotaFrom(views, t0)

	check := func(team, class string, gpus int64, cpu, mem string) {
		t.Helper()
		a := q[team][class]
		if a.GPUs != gpus || a.CPU.Cmp(resource.MustParse(cpu)) != 0 || a.Memory.Cmp(resource.MustParse(mem)) != 0 {
			t.Fatalf("%s %s = %d %s %s, want %d %s %s", team, class,
				a.GPUs, a.CPU.String(), a.Memory.String(), gpus, cpu, mem)
		}
	}
	check("team-a", "rtx4090-24g", 3, "12", "24Gi")
	check("team-a", "a100-80g", 1, "16", "32Gi")
	check("team-c", "a100-80g", 2, "2", "4Gi")
	// team-b lends nothing.
	check("team-b", "rtx4090-24g", 0, "0", "0")
	if _, ok := q["team-b"]; ok {
		t.Fatalf("team-b has an entry: %v", q["team-b"])
	}
}

func TestQuotaGPUsCappedByNode(t *testing.T) {
	capped := lendingView()
	capped.GPUs = 4
	capped.Allocatable = corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("2")}
	if q := QuotaFrom([]MachineView{capped}, t0); q["team-a"]["rtx4090-24g"].GPUs != 2 {
		t.Fatalf("GPUs %d with 2 allocatable, want 2", q["team-a"]["rtx4090-24g"].GPUs)
	}
	plain := lendingView()
	plain.GPUs = 4
	plain.Allocatable = corev1.ResourceList{}
	if q := QuotaFrom([]MachineView{plain}, t0); q["team-a"]["rtx4090-24g"].GPUs != 4 {
		t.Fatalf("GPUs %d with no allocatable entry, want 4", q["team-a"]["rtx4090-24g"].GPUs)
	}
}

func TestUnreconciledHoldMatchesAgent(t *testing.T) {
	if holdUnreconciled != string(state.UnreconciledWork) {
		t.Fatalf("controller looks for %q, agent reports %q", holdUnreconciled, state.UnreconciledWork)
	}
}
