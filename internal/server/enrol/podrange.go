package enrol

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/jmoiron/sqlx"
)

// ClusterCIDR is the cluster's pod network. Each incarnation gets one /24 of it,
// so it holds 2048 ranges.
var ClusterCIDR = netip.MustParsePrefix("10.40.0.0/13")

// PodRangeBits is the size of each incarnation's pod range.
const PodRangeBits = 24

// ErrNoPodRange means every /24 of ClusterCIDR is held by an unreleased incarnation.
var ErrNoPodRange = errors.New("no pod range left")

// podRanges is every /24 of ClusterCIDR, lowest first.
var podRanges = func() []string {
	n := 1 << (PodRangeBits - ClusterCIDR.Bits())
	base := ClusterCIDR.Addr().As4()
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	out := make([]string, n)
	for i := range n {
		a := start + uint32(i)<<8
		addr := netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)})
		out[i] = netip.PrefixFrom(addr, PodRangeBits).String()
	}
	return out
}()

// freePodRange picks a /24 of ClusterCIDR for a new incarnation. An incarnation
// holds its range, whatever its state, until its released_at is set. The lowest
// range no incarnation ever had comes first; once none is left, the range released
// longest ago. Call it inside the transaction that inserts the incarnation, so two
// enrolments cannot take the same range.
func freePodRange(ctx context.Context, q sqlx.QueryerContext) (string, error) {
	var rows []struct {
		PodCIDR    string       `db:"pod_cidr"`
		ReleasedAt sql.NullTime `db:"released_at"`
	}
	if err := sqlx.SelectContext(ctx, q, &rows, "SELECT pod_cidr, released_at FROM incarnations"); err != nil {
		return "", err
	}
	held := map[string]bool{}
	released := map[string]time.Time{} // latest release of each range ever used
	for _, r := range rows {
		if !r.ReleasedAt.Valid {
			held[r.PodCIDR] = true
			continue
		}
		if t, ok := released[r.PodCIDR]; !ok || r.ReleasedAt.Time.After(t) {
			released[r.PodCIDR] = r.ReleasedAt.Time
		}
	}

	best, bestAt := "", time.Time{}
	for _, p := range podRanges {
		if held[p] {
			continue
		}
		at, used := released[p]
		if !used {
			return p, nil
		}
		if best == "" || at.Before(bestAt) {
			best, bestAt = p, at
		}
	}
	if best == "" {
		return "", ErrNoPodRange
	}
	return best, nil
}
