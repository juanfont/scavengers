package enrol

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jmoiron/sqlx"
)

// Incarnation states.
const (
	StatePending = "pending"
	StateActive  = "active"
	StateRetired = "retired"
)

// Incarnation is one install of a machine, with its machine's class.
type Incarnation struct {
	ID        string `db:"id" json:"id"`
	MachineID string `db:"machine_id" json:"machine_id"`
	Seq       int    `db:"seq" json:"seq"`
	NodeName  string `db:"node_name" json:"node_name"`
	PodCIDR   string `db:"pod_cidr" json:"pod_cidr"`
	Hostname  string `db:"hostname" json:"hostname"`
	// PublicKey is the incarnation's ML-DSA-65 key, 1952 bytes. Its requests are signed with it.
	PublicKey []byte `db:"public_key" json:"-"`
	// BootstrapTokenID names the k3s bootstrap token still to delete, if any.
	BootstrapTokenID string     `db:"bootstrap_token_id" json:"-"`
	State            string     `db:"state" json:"state"`
	CreatedAt        time.Time  `db:"created_at" json:"created_at"`
	ApprovedAt       *time.Time `db:"approved_at" json:"approved_at,omitempty"`
	Class            string     `db:"class" json:"class"`
	// MachineRetired is set once the incarnation's machine is retired.
	MachineRetired bool `db:"machine_retired" json:"machine_retired"`
}

const incarnationSelect = `
	SELECT i.id, i.machine_id, i.seq, i.node_name, i.public_key, i.pod_cidr, i.hostname,
		i.bootstrap_token_id, i.state, i.created_at, i.approved_at, m.class,
		m.retired_at IS NOT NULL AS machine_retired
	FROM incarnations i JOIN machines m ON m.id = i.machine_id`

func getIncarnation(ctx context.Context, q sqlx.QueryerContext, where string, args ...any) (Incarnation, error) {
	var inc Incarnation
	err := sqlx.GetContext(ctx, q, &inc, incarnationSelect+" WHERE "+where, args...)
	if errors.Is(err, sql.ErrNoRows) {
		return Incarnation{}, ErrNotFound
	}
	return inc, err
}

// IncarnationByNode returns the incarnation whose node name is name, in any state,
// or ErrNotFound.
func (s *Store) IncarnationByNode(ctx context.Context, name string) (Incarnation, error) {
	return getIncarnation(ctx, s.db, "i.node_name = ?", name)
}

// Approve moves the newest pending incarnation of a machine that is not retired to
// active and returns it. ErrNotFound means there is none.
func (s *Store) Approve(ctx context.Context, machineID string) (Incarnation, error) {
	var inc Incarnation
	err := s.withTx(ctx, func(tx *sqlx.Tx) error {
		var err error
		inc, err = getIncarnation(ctx, tx,
			"i.machine_id = ? AND i.state = 'pending' AND m.retired_at IS NULL ORDER BY i.seq DESC LIMIT 1", machineID)
		if err != nil {
			return err
		}
		now := s.now()
		res, err := tx.ExecContext(ctx,
			"UPDATE incarnations SET state = 'active', approved_at = ? WHERE id = ? AND state = 'pending'", now, inc.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrNotFound
		}
		inc.State = StateActive
		inc.ApprovedAt = &now
		return nil
	})
	return inc, err
}

// ClearBootstrapToken forgets an incarnation's bootstrap token once it is deleted.
func (s *Store) ClearBootstrapToken(ctx context.Context, incarnationID string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE incarnations SET bootstrap_token_id = '' WHERE id = ?", incarnationID)
	return err
}
