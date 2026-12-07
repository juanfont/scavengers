package podfw

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

var (
	cidr = netip.MustParsePrefix("10.40.3.0/24")
	gw   = netip.MustParseAddr("10.40.3.1")
)

func TestInstallArguments(t *testing.T) {
	f := NewFake()
	if err := Install(context.Background(), f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	var wantCalls []string
	for _, f := range []string{"v4", "v6"} {
		wantCalls = append(wantCalls,
			f+" restore",
			f+" -t mangle -C INPUT -j SCAV-PODS",
			f+" -t mangle -I INPUT 1 -j SCAV-PODS",
			f+" -t mangle -C FORWARD -j SCAV-PODS",
			f+" -t mangle -I FORWARD 1 -j SCAV-PODS",
			// The filter table copy of an earlier version goes. There is
			// none here.
			f+" -t filter -L SCAV-PODS -n",
		)
	}
	if got := f.Calls(); !slices.Equal(got, wantCalls) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantCalls, "\n"))
	}
	wantRestore := []string{
		"*mangle\n" +
			":SCAV-PODS - [0:0]\n" +
			"-A SCAV-PODS ! -i cni0 -d 10.40.3.1/32 -p udp --dport 53 -j DROP\n" +
			"-A SCAV-PODS ! -i cni0 -d 10.40.3.1/32 -p tcp --dport 53 -j DROP\n" +
			"-A SCAV-PODS ! -i cni0 -j RETURN\n" +
			"-A SCAV-PODS -d 10.40.3.1/32 -p udp --dport 53 -j RETURN\n" +
			"-A SCAV-PODS -d 10.40.3.1/32 -p tcp --dport 53 -j RETURN\n" +
			"-A SCAV-PODS -d 100.64.0.0/10 -j DROP\n" +
			"-A SCAV-PODS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n" +
			"-A SCAV-PODS -m addrtype --dst-type LOCAL -j DROP\n" +
			"-A SCAV-PODS -m addrtype --dst-type BROADCAST -j DROP\n" +
			"-A SCAV-PODS -m addrtype --dst-type MULTICAST -j DROP\n" +
			"COMMIT\n",
		"*mangle\n" +
			":SCAV-PODS - [0:0]\n" +
			"-A SCAV-PODS ! -i cni0 -j RETURN\n" +
			"-A SCAV-PODS -d fd7a:115c:a1e0::/48 -j DROP\n" +
			"-A SCAV-PODS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n" +
			"-A SCAV-PODS -p tcp -m addrtype --dst-type LOCAL -j DROP\n" +
			"-A SCAV-PODS -p udp -m addrtype --dst-type LOCAL -j DROP\n" +
			"-A SCAV-PODS -p udp -d ff00::/8 -j DROP\n" +
			"COMMIT\n",
	}
	if got := f.Restores(); !slices.Equal(got, wantRestore) {
		t.Errorf("restore input:\n%q\nwant:\n%q", got, wantRestore)
	}
}

func TestInstallIdempotent(t *testing.T) {
	f := NewFake()
	for range 3 {
		if err := Install(context.Background(), f, cidr, gw); err != nil {
			t.Fatal(err)
		}
	}
	for _, v6 := range []bool{false, true} {
		for _, from := range []string{"INPUT", "FORWARD"} {
			if n := f.Jumps(v6, from); n != 1 {
				t.Errorf("v6=%v %s has %d jumps, want 1", v6, from, n)
			}
		}
	}
	if n := len(f.Rules(false)); n != 10 {
		t.Errorf("v4 chain has %d rules after three installs, want 10", n)
	}
	if n := len(f.Rules(true)); n != 6 {
		t.Errorf("v6 chain has %d rules, want 6", n)
	}
}

// TestRestoreFailureKeepsChain checks a failed restore leaves the earlier
// chain as it was, adds no jump, and is an error.
func TestRestoreFailureKeepsChain(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	if err := Install(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	before := f.Rules(false)
	f.SetRestoreErr(errors.New("restore broke"))
	other := netip.MustParsePrefix("10.41.0.0/24")
	if err := Install(ctx, f, other, netip.MustParseAddr("10.41.0.1")); err == nil {
		t.Fatal("install succeeded with a failing restore")
	}
	if got := f.Rules(false); !slices.Equal(got, before) {
		t.Errorf("chain changed by a failed restore: %q, was %q", got, before)
	}
	if f.Jumps(false, "INPUT") != 1 {
		t.Errorf("jumps changed: %d", f.Jumps(false, "INPUT"))
	}
}

func TestInstallFailure(t *testing.T) {
	f := NewFake()
	f.SetErr(errors.New("boom"))
	if err := Install(context.Background(), f, cidr, gw); err == nil {
		t.Fatal("install succeeded with a failing iptables")
	}
}

// failV6 fails ip6tables only.
type failV6 struct {
	*Fake
	err error
}

func (r failV6) Run(ctx context.Context, v6 bool, a ...string) error {
	if v6 {
		return r.err
	}
	return r.Fake.Run(ctx, v6, a...)
}

func (r failV6) Restore(ctx context.Context, v6 bool, in string) error {
	if v6 {
		return r.err
	}
	return r.Fake.Restore(ctx, v6, in)
}

func TestInstallNoIP6tablesIsDone(t *testing.T) {
	r := failV6{NewFake(), &exec.Error{Name: "ip6tables", Err: exec.ErrNotFound}}
	if err := Install(context.Background(), r, cidr, gw); err != nil {
		t.Fatalf("a missing ip6tables failed the install: %v", err)
	}
	if r.Jumps(false, "INPUT") != 1 {
		t.Error("the v4 part was not installed")
	}
	if err := Remove(context.Background(), r); err != nil {
		t.Fatalf("a missing ip6tables failed the removal: %v", err)
	}
}

func TestInstallFailingIP6tablesFails(t *testing.T) {
	r := failV6{NewFake(), errors.New("ip6tables: permission denied")}
	if err := Install(context.Background(), r, cidr, gw); err == nil {
		t.Fatal("a failing ip6tables counted as done")
	}
}

func TestRemove(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	// Nothing there is not an error.
	if err := Remove(ctx, f); err != nil {
		t.Fatalf("remove on a clean machine: %v", err)
	}
	if err := Install(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	// A duplicate jump from an older crash goes too.
	if err := f.Run(ctx, false, "-t", "mangle", "-I", "INPUT", "1", "-j", Chain); err != nil {
		t.Fatal(err)
	}
	// So do the chain and jumps an earlier version put in the filter table.
	for _, v6 := range []bool{false, true} {
		for _, a := range [][]string{
			{"-t", "filter", "-N", Chain},
			{"-t", "filter", "-A", Chain, "-j", "DROP"},
			{"-t", "filter", "-I", "INPUT", "1", "-j", Chain},
			{"-t", "filter", "-I", "FORWARD", "1", "-j", Chain},
		} {
			if err := f.Run(ctx, v6, a...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := Remove(ctx, f); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		for _, table := range []string{"mangle", "filter"} {
			if f.HasChainIn(v6, table) || f.JumpsIn(v6, table, "INPUT") != 0 || f.JumpsIn(v6, table, "FORWARD") != 0 {
				t.Errorf("v6=%v %s: chain or jumps left", v6, table)
			}
		}
	}
	if err := Remove(ctx, f); err != nil {
		t.Fatalf("second remove: %v", err)
	}
}

// TestInstallLeavesFilter checks nothing goes in the filter table, where
// kube-router's jump comes first and accepts allowed pod traffic.
func TestInstallLeavesFilter(t *testing.T) {
	f := NewFake()
	if err := Install(context.Background(), f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		if f.HasChainIn(v6, "filter") || f.JumpsIn(v6, "filter", "INPUT") != 0 || f.JumpsIn(v6, "filter", "FORWARD") != 0 {
			t.Errorf("v6=%v: install touched the filter table", v6)
		}
		if !f.HasChainIn(v6, "mangle") || f.JumpsIn(v6, "mangle", "INPUT") != 1 || f.JumpsIn(v6, "mangle", "FORWARD") != 1 {
			t.Errorf("v6=%v: chain or jumps missing from mangle", v6)
		}
	}
}

// TestInstallRemovesFilterCopy checks an upgraded agent drops the chain and
// jumps an earlier version put in the filter table.
func TestInstallRemovesFilterCopy(t *testing.T) {
	f := NewFake()
	ctx := context.Background()
	for _, v6 := range []bool{false, true} {
		for _, a := range [][]string{
			{"-t", "filter", "-N", Chain},
			{"-t", "filter", "-I", "INPUT", "1", "-j", Chain},
			{"-t", "filter", "-I", "FORWARD", "1", "-j", Chain},
		} {
			if err := f.Run(ctx, v6, a...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := Install(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		if f.HasChainIn(v6, "filter") || f.JumpsIn(v6, "filter", "INPUT") != 0 || f.JumpsIn(v6, "filter", "FORWARD") != 0 {
			t.Errorf("v6=%v: the filter copy is still there", v6)
		}
	}
}

func TestInstallGatewayOutsideRange(t *testing.T) {
	f := NewFake()
	if err := Install(context.Background(), f, cidr, netip.MustParseAddr("10.40.4.1")); err == nil {
		t.Fatal("install accepted a gateway outside the pod range")
	}
	if len(f.Calls()) != 0 {
		t.Errorf("calls %q", f.Calls())
	}
}

// TestEnsureLeavesAWholeChainAlone checks Ensure installs a missing chain,
// puts back a lost jump, and does not rewrite a chain that is all there, as
// that would reset its drop counters.
func TestEnsureLeavesAWholeChainAlone(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	if err := Ensure(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	if !f.HasChain(false) || f.Jumps(false, "INPUT") != 1 {
		t.Fatal("first Ensure did not install")
	}
	n := len(f.Restores())
	if err := Ensure(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	if got := len(f.Restores()); got != n {
		t.Fatalf("Ensure rewrote a whole chain: %d restores, want %d", got, n)
	}
	f.Wipe()
	if err := Ensure(ctx, f, cidr, gw); err != nil {
		t.Fatal(err)
	}
	if !f.HasChain(false) || f.Jumps(false, "FORWARD") != 1 || len(f.Restores()) == n {
		t.Fatal("Ensure did not restore a wiped chain")
	}
}
