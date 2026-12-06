package dnat

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestEnsureInsertsOnlyWhenMissing(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	inserted, err := Ensure(ctx, f)
	if err != nil || !inserted {
		t.Fatalf("first Ensure = %v, %v, want inserted", inserted, err)
	}
	if !f.Present() {
		t.Fatal("rule not in place")
	}
	inserted, err = Ensure(ctx, f)
	if err != nil || inserted {
		t.Fatalf("second Ensure = %v, %v, want no insert", inserted, err)
	}
	if n := f.Count(); n != 1 {
		t.Fatalf("%d rules, want 1", n)
	}
	want := "-t nat -I OUTPUT -d 198.18.0.1/32 -p tcp --dport 6443 -j DNAT --to-destination 127.0.0.1:16443"
	if !slices.Contains(f.Calls(), want) {
		t.Fatalf("calls %q, want one %q", f.Calls(), want)
	}
}

func TestRemoveOnlyWhenPresent(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	removed, err := Remove(ctx, f)
	if err != nil || removed {
		t.Fatalf("Remove with no rule = %v, %v", removed, err)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c, " -D ") {
			t.Fatalf("deleted with no rule: %q", c)
		}
	}
	f.Insert()
	f.Insert()
	removed, err = Remove(ctx, f)
	if err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	if f.Present() {
		t.Fatal("rule still there")
	}
}

func TestIptablesErrorIsNotMissing(t *testing.T) {
	f := NewFake()
	f.SetErr(errors.New("iptables: not found"))
	if inserted, err := Ensure(context.Background(), f); err == nil || inserted {
		t.Fatalf("Ensure = %v, %v, want an error", inserted, err)
	}
	if _, err := Remove(context.Background(), f); err == nil {
		t.Fatal("Remove hid the error")
	}
}
