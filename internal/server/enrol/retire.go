package enrol

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/juanfont/scavengers/internal/server/tailnet"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Retirement steps, in the order they run. Each is recorded in retire_steps once
// done, so a retirement that stops halfway resumes where it stopped.
const (
	// StepDeleteNode deletes the incarnation's k3s Node.
	StepDeleteNode = "delete_node"
	// StepExpireTailnet expires its tailnet node.
	StepExpireTailnet = "expire_tailnet"
	// StepDeleteToken deletes the k3s bootstrap token it still has, if any.
	StepDeleteToken = "delete_token"
	// StepReleaseRange sets released_at, so another incarnation may take the pod
	// range. It runs only once every step before it is done.
	StepReleaseRange = "release_range"
)

// SweepInterval is how often the Retirer retries unfinished retirements.
const SweepInterval = 30 * time.Second

var (
	// ErrCleanupPending means the incarnation is retired but some cleanup step
	// failed. The retirement stands; calling Retire again, or the sweep, retries
	// the steps not yet done.
	ErrCleanupPending = errors.New("retirement cleanup pending")

	errNotWired = errors.New("cleanup not wired in yet")
)

// NodeDeleter deletes a k3s Node by name. A Node that does not exist counts as
// deleted and returns nil. k3s.Nodes implements it.
type NodeDeleter interface {
	DeleteNode(ctx context.Context, name string) error
}

// TailnetExpirer expires the tailnet node with hostname, and returns an error
// wrapping tailnet.ErrNodeNotFound when there is none. tailnet.Tailnet implements
// it.
type TailnetExpirer interface {
	ExpireNode(ctx context.Context, hostname string) error
}

// TokenDeleter deletes a k3s bootstrap token by id. A token that does not exist
// counts as deleted and returns nil. k3s.Tokens implements it.
type TokenDeleter interface {
	DeleteBootstrapToken(ctx context.Context, id string) error
}

var _ TailnetExpirer = (*tailnet.Tailnet)(nil)

type tombstoned struct {
	ID       string `db:"id"`
	NodeName string `db:"node_name"`
}

// tombstone moves the pending and active incarnations matching where to retired
// at now, inside tx, and returns them.
func tombstone(ctx context.Context, tx *sqlx.Tx, now time.Time, where string, args ...any) ([]tombstoned, error) {
	var gone []tombstoned
	if err := tx.SelectContext(ctx, &gone,
		"SELECT id, node_name FROM incarnations WHERE state IN ('pending', 'active') AND "+where+" ORDER BY seq",
		args...); err != nil {
		return nil, err
	}
	for _, g := range gone {
		if _, err := tx.ExecContext(ctx,
			"UPDATE incarnations SET state = 'retired', tombstoned_at = ? WHERE id = ? AND state != 'retired'",
			now, g.ID); err != nil {
			return nil, err
		}
	}
	return gone, nil
}

// Retire retires an incarnation: one transaction tombstones it, then the cleanup
// steps run, each recorded once done. Retire is idempotent: on an incarnation
// already retired it runs only the steps not yet done, and on one already released
// it does nothing. ErrNotFound means no such incarnation. ErrCleanupPending means
// the tombstone holds but a step failed; it is retried on the next call or sweep.
func (s *Store) Retire(ctx context.Context, incarnationID string) error {
	err := s.withTx(ctx, func(tx *sqlx.Tx) error {
		var n int
		if err := tx.GetContext(ctx, &n, "SELECT COUNT(*) FROM incarnations WHERE id = ?", incarnationID); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err := tombstone(ctx, tx, s.now(), "id = ?", incarnationID)
		return err
	})
	if err != nil {
		return err
	}
	return s.cleanup(ctx, incarnationID)
}

// RetireMachine retires a machine and every incarnation of it not yet retired, in
// one transaction, then runs the cleanup of each of its unreleased incarnations.
// It returns the node names it retired now. Its join tokens stop working with the
// commit. Retiring a retired machine again only retries cleanup. ErrNotFound means
// no such machine; ErrCleanupPending as for Retire.
func (s *Store) RetireMachine(ctx context.Context, machineID string) ([]string, error) {
	var gone []tombstoned
	err := s.withTx(ctx, func(tx *sqlx.Tx) error {
		var n int
		if err := tx.GetContext(ctx, &n, "SELECT COUNT(*) FROM machines WHERE id = ?", machineID); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx,
			"UPDATE machines SET retired_at = ? WHERE id = ? AND retired_at IS NULL", now, machineID); err != nil {
			return err
		}
		var err error
		gone, err = tombstone(ctx, tx, now, "machine_id = ?", machineID)
		return err
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, len(gone))
	for i, g := range gone {
		names[i] = g.NodeName
	}

	var ids []string
	if err := s.db.SelectContext(ctx, &ids,
		"SELECT id FROM incarnations WHERE machine_id = ? AND state = 'retired' AND released_at IS NULL ORDER BY seq",
		machineID); err != nil {
		return names, fmt.Errorf("%w: listing retired incarnations: %w", ErrCleanupPending, err)
	}
	var errs []error
	for _, id := range ids {
		if err := s.cleanup(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return names, errors.Join(errs...)
}

// IncarnationKey returns the id, node name and public key of the incarnation named
// by id, node name, or both, whatever its state. When both are given they must
// name the same incarnation. ErrNotFound means none does.
func (s *Store) IncarnationKey(ctx context.Context, incarnationID, nodeName string) (id, node string, key ed25519.PublicKey, err error) {
	var row struct {
		ID        string `db:"id"`
		NodeName  string `db:"node_name"`
		PublicKey []byte `db:"public_key"`
	}
	switch {
	case incarnationID != "" && nodeName != "":
		err = s.db.GetContext(ctx, &row,
			"SELECT id, node_name, public_key FROM incarnations WHERE id = ? AND node_name = ?", incarnationID, nodeName)
	case incarnationID != "":
		err = s.db.GetContext(ctx, &row, "SELECT id, node_name, public_key FROM incarnations WHERE id = ?", incarnationID)
	case nodeName != "":
		err = s.db.GetContext(ctx, &row, "SELECT id, node_name, public_key FROM incarnations WHERE node_name = ?", nodeName)
	default:
		return "", "", nil, ErrNotFound
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, ErrNotFound
	}
	if err != nil {
		return "", "", nil, err
	}
	return row.ID, row.NodeName, ed25519.PublicKey(row.PublicKey), nil
}

// cleanup runs the steps of a retired incarnation that are not yet done. Steps
// before release_range run even when an earlier one fails, so a k3s outage does
// not keep the tailnet node live; release_range waits for all of them.
func (s *Store) cleanup(ctx context.Context, id string) error {
	var inc struct {
		NodeName   string       `db:"node_name"`
		State      string       `db:"state"`
		ReleasedAt sql.NullTime `db:"released_at"`
	}
	err := s.db.GetContext(ctx, &inc, "SELECT node_name, state, released_at FROM incarnations WHERE id = ?", id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCleanupPending, err)
	}
	if inc.State != StateRetired {
		return fmt.Errorf("incarnation %s is %s, not retired", inc.NodeName, inc.State)
	}
	if inc.ReleasedAt.Valid {
		return nil
	}

	var steps []string
	if err := s.db.SelectContext(ctx, &steps, "SELECT step FROM retire_steps WHERE incarnation_id = ?", id); err != nil {
		return fmt.Errorf("%w for %s: %w", ErrCleanupPending, inc.NodeName, err)
	}
	done := map[string]bool{}
	for _, st := range steps {
		done[st] = true
	}

	var errs []error
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{StepDeleteNode, func() error { return s.deleteNode(ctx, inc.NodeName) }},
		{StepExpireTailnet, func() error { return s.expireTailnet(ctx, inc.NodeName) }},
		{StepDeleteToken, func() error { return s.deleteToken(ctx, id) }},
	} {
		if done[step.name] {
			continue
		}
		if err := step.run(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", step.name, err))
			continue
		}
		if err := markDone(ctx, s.db, id, step.name, s.now()); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: %w", step.name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w for %s: %w", ErrCleanupPending, inc.NodeName, errors.Join(errs...))
	}

	err = s.withTx(ctx, func(tx *sqlx.Tx) error {
		now := s.now()
		if err := markDone(ctx, tx, id, StepReleaseRange, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			"UPDATE incarnations SET released_at = ? WHERE id = ? AND released_at IS NULL", now, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("%w for %s: %s: %w", ErrCleanupPending, inc.NodeName, StepReleaseRange, err)
	}
	return nil
}

func markDone(ctx context.Context, q sqlx.ExecerContext, id, step string, at time.Time) error {
	_, err := q.ExecContext(ctx,
		"INSERT INTO retire_steps (incarnation_id, step, done_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
		id, step, at)
	return err
}

func (s *Store) deleteNode(ctx context.Context, name string) error {
	if s.cfg.Nodes == nil {
		return errNotWired
	}
	return s.cfg.Nodes.DeleteNode(ctx, name)
}

func (s *Store) expireTailnet(ctx context.Context, name string) error {
	if s.cfg.Tailnet == nil {
		return errNotWired
	}
	err := s.cfg.Tailnet.ExpireNode(ctx, name)
	if errors.Is(err, tailnet.ErrNodeNotFound) {
		return nil
	}
	return err
}

// deleteToken deletes the bootstrap token the incarnation still has, then forgets
// it. It reads the id afresh, as the binder may have deleted the token already.
func (s *Store) deleteToken(ctx context.Context, id string) error {
	var tokenID string
	if err := s.db.GetContext(ctx, &tokenID, "SELECT bootstrap_token_id FROM incarnations WHERE id = ?", id); err != nil {
		return err
	}
	if tokenID == "" {
		return nil
	}
	if s.cfg.Tokens == nil {
		return errNotWired
	}
	if err := s.cfg.Tokens.DeleteBootstrapToken(ctx, tokenID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"UPDATE incarnations SET bootstrap_token_id = '' WHERE id = ? AND bootstrap_token_id = ?", id, tokenID)
	return err
}

// sweep retries the cleanup of every retired incarnation not yet released.
func (s *Store) sweep(ctx context.Context) error {
	var ids []string
	if err := s.db.SelectContext(ctx, &ids,
		"SELECT id FROM incarnations WHERE state = 'retired' AND released_at IS NULL ORDER BY tombstoned_at, id"); err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.cleanup(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Retirer retries unfinished retirements in the background.
type Retirer struct {
	Store *Store
	// Interval is how often Run sweeps, SweepInterval when zero.
	Interval time.Duration
	Logger   *zerolog.Logger
}

// Sweep runs the cleanup steps not yet done of every retired incarnation that is
// not released. Its error joins those of each incarnation.
func (r *Retirer) Sweep(ctx context.Context) error { return r.Store.sweep(ctx) }

// Run sweeps at once and then every Interval until ctx is done.
func (r *Retirer) Run(ctx context.Context) {
	logger := log.Logger
	if r.Logger != nil {
		logger = *r.Logger
	}
	logger = logger.With().Str("component", "retirer").Logger()
	interval := r.Interval
	if interval == 0 {
		interval = SweepInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := r.Sweep(ctx); err != nil && ctx.Err() == nil {
			logger.Warn().Err(err).Msg("Retrying retirement cleanup")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
