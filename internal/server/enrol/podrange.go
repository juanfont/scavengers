package enrol

import (
	"context"
	"errors"
	"net/netip"

	"github.com/jmoiron/sqlx"
)

// ClusterCIDR is the cluster's pod network. Each incarnation gets one /24 of it.
var ClusterCIDR = netip.MustParsePrefix("10.42.0.0/16")

// ErrNoPodRange means every /24 of ClusterCIDR is held by some incarnation.
var ErrNoPodRange = errors.New("no pod range left")

// freePodRange returns the lowest /24 of ClusterCIDR that no incarnation holds,
// whatever its state: a retired incarnation keeps its range for as long as its row
// exists. Call it inside the transaction that inserts the incarnation, so two
// enrolments cannot take the same range.
func freePodRange(ctx context.Context, q sqlx.QueryerContext) (string, error) {
	var held []string
	if err := sqlx.SelectContext(ctx, q, &held, "SELECT pod_cidr FROM incarnations"); err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(held))
	for _, c := range held {
		taken[c] = true
	}
	base := ClusterCIDR.Addr().As4()
	for i := range 256 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{base[0], base[1], byte(i), 0}), 24)
		if !taken[p.String()] {
			return p.String(), nil
		}
	}
	return "", ErrNoPodRange
}
