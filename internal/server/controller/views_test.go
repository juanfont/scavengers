package controller

import (
	"context"
	"testing"
	"time"
)

func TestViews(t *testing.T) {
	h := newHarness(t)
	if v := h.c.Views(); v != nil {
		t.Fatalf("Views before a pass = %v, want nil", v)
	}
	h.addMachine("n1", "team-a")
	h.addMachine("n2", "team-a")

	h.at(5 * time.Second)
	v := h.c.Views()
	if got := v["m-n1"]; got.Lending || got.Reason != "warming up" || got.Phase != "lending" {
		t.Fatalf("during the warm-up m-n1 = %+v", got)
	}

	h.report("n1", "lending")
	h.renew("n1")
	h.report("n2", "owner-held")
	h.reports.mu.Lock()
	seen := h.reports.seen["inc-n2"]
	seen.Report.Holds = []string{"owner"}
	h.reports.seen["inc-n2"] = seen
	h.reports.mu.Unlock()
	h.renew("n2")
	reported := h.now
	h.at(15 * time.Second)
	v = h.c.Views()
	if got := v["m-n1"]; !got.Lending || got.Reason != "" || got.Phase != "lending" || !got.LastReport.Equal(reported) {
		t.Fatalf("m-n1 = %+v", got)
	}
	got := v["m-n2"]
	if got.Lending || got.Reason != "owner-held" || len(got.Holds) != 1 || got.Holds[0] != "owner" {
		t.Fatalf("m-n2 = %+v", got)
	}

	// Views hands out a copy.
	got.Holds[0] = "changed"
	delete(v, "m-n1")
	if again := h.c.Views(); len(again) != 2 || again["m-n2"].Holds[0] != "owner" {
		t.Fatalf("Views changed by its caller: %+v", again)
	}
}

// An admin hold stops a machine lending at once, before its agent reports
// the hold, and its node is tainted held.
func TestAdminHoldLendsNothing(t *testing.T) {
	h := newHarness(t)
	h.addMachine("n1", "team-a")
	m := h.store.machines["m-n1"]
	m.AdminHold, m.AdminNote = true, "disk swap"
	h.store.machines["m-n1"] = m
	h.at(15 * time.Second)
	if q := h.gpuQuota("team-a", classes[0]); q != "0" {
		t.Fatalf("team-a quota %s with the machine held, want 0", q)
	}
	if !h.held("n1") {
		t.Fatal("admin held node not tainted")
	}
	if got := h.c.Views()["m-n1"]; got.Lending || got.Reason != "admin hold" || !got.AdminHold {
		t.Fatalf("m-n1 = %+v", got)
	}
}

// A store error keeps the last views.
func TestViewsKeptOnStoreError(t *testing.T) {
	h := newHarness(t)
	h.addMachine("n1", "team-a")
	h.at(15 * time.Second)
	h.c.Store = errStore{}
	h.now = t0.Add(17 * time.Second)
	if err := h.c.reconcile(context.Background()); err == nil {
		t.Fatal("no error from a failing store")
	}
	if got := h.c.Views()["m-n1"]; !got.Lending {
		t.Fatalf("m-n1 after a store error = %+v", got)
	}
}
