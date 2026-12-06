package enrol

import (
	"context"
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
	// StepExpireTailnet revokes the tailnet key it enrolled with and expires
	// every tailnet node that registered with that key. It is done only on an
	// attempt that starts TailnetSettle after the revoke.
	StepExpireTailnet = "expire_tailnet"
	// StepRevokeKey is recorded inside StepExpireTailnet once the key is
	// revoked. Its done_at starts the settle delay.
	StepRevokeKey = "revoke_key"
	// StepDeleteToken deletes the k3s bootstrap token it still has, if any.
	StepDeleteToken = "delete_token"
	// StepReleaseRange sets released_at, so another incarnation may take the pod
	// range. It runs only once every step before it is done.
	StepReleaseRange = "release_range"
)

// SweepInterval is how often the Retirer retries unfinished retirements.
const SweepInterval = 30 * time.Second

// TailnetSettle is how long after revoking an incarnation's tailnet key an
// expire attempt must start before it may mark the tailnet step done. Headscale
// commits a new node before it lists it, so a registration that beat the revoke
// can show up a moment after the first attempt looked. Tests shorten it.
var TailnetSettle = 30 * time.Second

var (
	// ErrCleanupPending means the incarnation is retired but some cleanup step
	// failed. The retirement stands; calling Retire again, or the sweep, retries
	// the steps not yet done.
	ErrCleanupPending = errors.New("retirement cleanup pending")

	errNotWired = errors.New("cleanup not wired in yet")
	errSettling = errors.New("tailnet key revoked, waiting for late registrations to show")
)

// NodeDeleter deletes a k3s Node by name. A Node that does not exist counts as
// deleted and returns nil. k3s.Nodes implements it.
type NodeDeleter interface {
	DeleteNode(ctx context.Context, name string) error
}

// TailnetExpirer cuts a retired incarnation off the tailnet. tailnet.Tailnet
// implements it.
type TailnetExpirer interface {
	// RevokeKey revokes the pre-auth key keyID, so it registers no node from
	// then on. A key that is gone is not an error.
	RevokeKey(ctx context.Context, keyID uint64) error
	// ExpireNodesByKey expires every node listed as registered with keyID. No
	// such node is not an error.
	ExpireNodesByKey(ctx context.Context, keyID uint64) error
	// ExpireNode expires the nodes reporting hostname, and returns an error
	// wrapping tailnet.ErrNodeNotFound when there is none. It is the fallback
	// for an incarnation with no key id recorded.
	ExpireNode(ctx context.Context, hostname string) error
}

// TokenDeleter deletes a k3s bootstrap token by id. A token that does not exist
// counts as deleted and returns nil. k3s.Tokens implements it.
type TokenDeleter interface {
	DeleteBootstrapToken(ctx context.Context, id string) error
}

var (
	_ TailnetExpirer = (*tailnet.Tailnet)(nil)
	_ NodeKeys       = (*tailnet.Tailnet)(nil)
)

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

// LeaveTarget is what the leave handler needs to know about an incarnation.
type LeaveTarget struct {
	ID        string `db:"id"`
	NodeName  string `db:"node_name"`
	State     string `db:"state"`
	PublicKey []byte `db:"public_key"`
}

// LeaveTarget returns the incarnation named by id, node name, or both, whatever
// its state. When both are given they must name the same incarnation.
// ErrNotFound means none does.
func (s *Store) LeaveTarget(ctx context.Context, incarnationID, nodeName string) (LeaveTarget, error) {
	const q = "SELECT id, node_name, state, public_key FROM incarnations WHERE "
	var (
		t   LeaveTarget
		err error
	)
	switch {
	case incarnationID != "" && nodeName != "":
		err = s.db.GetContext(ctx, &t, q+"id = ? AND node_name = ?", incarnationID, nodeName)
	case incarnationID != "":
		err = s.db.GetContext(ctx, &t, q+"id = ?", incarnationID)
	case nodeName != "":
		err = s.db.GetContext(ctx, &t, q+"node_name = ?", nodeName)
	default:
		return LeaveTarget{}, ErrNotFound
	}
	if errors.Is(err, sql.ErrNoRows) {
		return LeaveTarget{}, ErrNotFound
	}
	return t, err
}

// cleanup runs the steps of a retired incarnation that are not yet done. Steps
// before release_range run even when an earlier one fails, so a k3s outage does
// not keep the tailnet node live; release_range waits for all of them.
func (s *Store) cleanup(ctx context.Context, id string) error {
	var inc struct {
		NodeName   string       `db:"node_name"`
		State      string       `db:"state"`
		KeyID      int64        `db:"tailnet_key_id"`
		ReleasedAt sql.NullTime `db:"released_at"`
	}
	err := s.db.GetContext(ctx, &inc,
		"SELECT node_name, state, tailnet_key_id, released_at FROM incarnations WHERE id = ?", id)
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
		{StepExpireTailnet, func() error { return s.expireTailnet(ctx, id, inc.NodeName, uint64(inc.KeyID)) }},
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

// expireTailnet goes by the key the incarnation enrolled with: the hostname a
// node reports is its own say, so it neither proves a node is this
// incarnation's nor that it is not. It is two-phase. The key is revoked once,
// and the revoke recorded. Every attempt then expires the nodes listed for the
// key, but returns nil, so the step is done, only when it started TailnetSettle
// after the revoke: a registration that beat the revoke may be listed late.
// Only with no key id recorded does it fall back to the hostname, where a
// missing node counts as done.
func (s *Store) expireTailnet(ctx context.Context, id, name string, keyID uint64) error {
	if s.cfg.Tailnet == nil {
		return errNotWired
	}
	if keyID != 0 {
		var revokedAt time.Time
		err := s.db.GetContext(ctx, &revokedAt,
			"SELECT done_at FROM retire_steps WHERE incarnation_id = ? AND step = ?", id, StepRevokeKey)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := s.cfg.Tailnet.RevokeKey(ctx, keyID); err != nil {
				return err
			}
			revokedAt = s.now()
			if err := markDone(ctx, s.db, id, StepRevokeKey, revokedAt); err != nil {
				return fmt.Errorf("recording %s: %w", StepRevokeKey, err)
			}
		case err != nil:
			return err
		}
		start := s.now()
		if err := s.cfg.Tailnet.ExpireNodesByKey(ctx, keyID); err != nil {
			return err
		}
		if start.Before(revokedAt.Add(TailnetSettle)) {
			return fmt.Errorf("%w until %s", errSettling, revokedAt.Add(TailnetSettle).Format(time.RFC3339))
		}
		return nil
	}
	log.Error().Str("node", name).
		Msg("No tailnet key recorded for this incarnation. Expiring by hostname, which the node itself reports")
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

// sweep retries the cleanup of every retired incarnation not yet released, and
// calls each with every incarnation's outcome.
func (s *Store) sweep(ctx context.Context, each func(id string, err error)) error {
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
		err := s.cleanup(ctx, id)
		if each != nil {
			each(id, err)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Kick wakes the Retirer for a sweep now. It never blocks.
func (s *Store) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Retirer retries unfinished retirements in the background.
type Retirer struct {
	Store *Store
	// Interval is how often Run sweeps; SweepInterval when zero or less.
	Interval time.Duration
	Logger   *zerolog.Logger

	stuck map[string]string // incarnation id to the last error logged for it
}

// Sweep runs the cleanup steps not yet done of every retired incarnation that is
// not released. Its error joins those of each incarnation.
func (r *Retirer) Sweep(ctx context.Context) error { return r.Store.sweep(ctx, nil) }

func (r *Retirer) logger() zerolog.Logger {
	logger := log.Logger
	if r.Logger != nil {
		logger = *r.Logger
	}
	return logger.With().Str("component", "retirer").Logger()
}

// sweepAndLog sweeps and logs each stuck incarnation's error only when it differs
// from the one last logged for it.
func (r *Retirer) sweepAndLog(ctx context.Context) {
	logger := r.logger()
	if r.stuck == nil {
		r.stuck = map[string]string{}
	}
	seen := map[string]bool{}
	err := r.Store.sweep(ctx, func(id string, err error) {
		if err == nil {
			return
		}
		seen[id] = true
		if msg := err.Error(); r.stuck[id] != msg {
			r.stuck[id] = msg
			logger.Warn().Err(err).Str("incarnation", id).Msg("Retirement cleanup failed. Retrying")
		}
	})
	if ctx.Err() != nil {
		return
	}
	for id := range r.stuck {
		if !seen[id] {
			delete(r.stuck, id)
		}
	}
	if err != nil && len(seen) == 0 {
		logger.Warn().Err(err).Msg("Listing retirements to retry")
	}
}

// Run sweeps at once, then every Interval and whenever an enrolment retires an
// earlier install, until ctx is done.
func (r *Retirer) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = SweepInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		r.sweepAndLog(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.Store.kick:
		}
	}
}
