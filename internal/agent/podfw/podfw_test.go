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
	want := []string{
		"v4 -t filter -N SCAV-PODS",
		"v4 -t filter -F SCAV-PODS",
		"v4 -t filter -A SCAV-PODS ! -s 10.40.3.0/24 -j RETURN",
		"v4 -t filter -A SCAV-PODS -d 10.40.3.1/32 -p udp --dport 53 -j ACCEPT",
		"v4 -t filter -A SCAV-PODS -d 10.40.3.1/32 -p tcp --dport 53 -j ACCEPT",
		"v4 -t filter -A SCAV-PODS -d 100.64.0.0/10 -j DROP",
		"v4 -t filter -A SCAV-PODS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"v4 -t filter -A SCAV-PODS -m addrtype --dst-type LOCAL -j DROP",
		"v4 -t filter -C INPUT -j SCAV-PODS",
		"v4 -t filter -I INPUT 1 -j SCAV-PODS",
		"v4 -t filter -C FORWARD -j SCAV-PODS",
		"v4 -t filter -I FORWARD 1 -j SCAV-PODS",
		"v6 -t filter -N SCAV-PODS",
		"v6 -t filter -F SCAV-PODS",
		"v6 -t filter -A SCAV-PODS ! -i cni0 -j RETURN",
		"v6 -t filter -A SCAV-PODS -d fd7a:115c:a1e0::/48 -j DROP",
		"v6 -t filter -C INPUT -j SCAV-PODS",
		"v6 -t filter -I INPUT 1 -j SCAV-PODS",
		"v6 -t filter -C FORWARD -j SCAV-PODS",
		"v6 -t filter -I FORWARD 1 -j SCAV-PODS",
	}
	if got := f.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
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
	if n := len(f.Rules(false)); n != 6 {
		t.Errorf("v4 chain has %d rules after three installs, want 6", n)
	}
	if n := len(f.Rules(true)); n != 2 {
		t.Errorf("v6 chain has %d rules, want 2", n)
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
	if err := f.Run(ctx, false, "-t", "filter", "-I", "INPUT", "1", "-j", Chain); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		if f.HasChain(v6) || f.Jumps(v6, "INPUT") != 0 || f.Jumps(v6, "FORWARD") != 0 {
			t.Errorf("v6=%v: chain or jumps left", v6)
		}
	}
	if err := Remove(ctx, f); err != nil {
		t.Fatalf("second remove: %v", err)
	}
}
