// Package enrol keeps machines, their join tokens and their incarnations, and
// trades a join token for what a machine needs to join.
package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/tailnet"
)

const (
	// TokenPrefix starts every join token.
	TokenPrefix = "scav_"
	// TokenTTL is how long a join token stays valid.
	TokenTTL = 15 * time.Minute
	// TailnetKeyTTL is how long the tailnet key handed out at enrolment lasts.
	TailnetKeyTTL = 15 * time.Minute
	// BootstrapTTL is how long the k3s bootstrap token lasts.
	BootstrapTTL = 10 * time.Minute

	maxHostname = 253
)

var (
	// ErrTokenInvalid covers unknown, used and expired tokens alike.
	ErrTokenInvalid = errors.New("join token not valid")
	// ErrBadRequest wraps any request the caller got wrong.
	ErrBadRequest = errors.New("bad request")
	// ErrNotReady means the tailnet or k3s is not wired in yet.
	ErrNotReady = errors.New("enrolment not ready")
	// ErrNotFound means no such machine, or a retired one.
	ErrNotFound = errors.New("machine not found")
)

var (
	hostnameRE = regexp.MustCompile(`^[A-Za-z0-9.-]*$`)
	b32        = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// NodeKeys mints tailnet preauth keys and returns each with its Headscale id.
// tailnet.Tailnet implements it.
type NodeKeys interface {
	NodeKeyID(ctx context.Context, reusable bool, tags []string, ttl time.Duration) (key string, id uint64, err error)
}

// BootstrapTokens mints k3s bootstrap tokens and returns the token and its id.
type BootstrapTokens interface {
	Create(ctx context.Context, ttl time.Duration, description string) (token, id string, err error)
}

// Config is what a Store needs beyond its database. Enrol answers ErrNotReady
// until Keys and Bootstrap are set.
type Config struct {
	Keys      NodeKeys
	Bootstrap BootstrapTokens
	// ServerTailnetIP is the server node's tailnet address, from ServeAPI.
	ServerTailnetIP string
	// ControlURL is Headscale's public URL, config tailnet.server_url. Agents
	// register their tailnet node there.
	ControlURL string
	// PodMaxPIDs and Reserve are the kubelet limits every machine gets, from
	// config node.
	PodMaxPIDs int
	Reserve    joinproto.Reserve
	// Nodes, Tailnet and Tokens run the cleanup of a retired incarnation. Until
	// they are set, a retirement is recorded and its cleanup waits.
	Nodes   NodeDeleter
	Tailnet TailnetExpirer
	Tokens  TokenDeleter
	// Classes and Teams are what config allows. A machine's team may also be empty.
	Classes []string
	Teams   []string
	// Now is the clock, time.Now when nil.
	Now func() time.Time
}

// Store keeps machines, join tokens and incarnations.
type Store struct {
	db  *sqlx.DB
	cfg Config
	// kick wakes the Retirer when an enrolment retired an earlier install.
	kick chan struct{}
}

// Machine is a machine an owner registered.
type Machine struct {
	ID         string `db:"id" json:"id"`
	OwnerEmail string `db:"owner_email" json:"owner_email"`
	Class      string `db:"class" json:"class"`
	// Team is empty for a machine with none, which lends nothing to anyone.
	Team      string     `db:"team" json:"team"`
	CreatedAt time.Time  `db:"created_at" json:"created_at"`
	RetiredAt *time.Time `db:"retired_at" json:"retired_at,omitempty"`
	// State and NodeName are those of the machine's newest install, empty when
	// it has none. Only Machines and MachinesOf fill them.
	State    string `db:"state" json:"state"`
	NodeName string `db:"node_name" json:"node_name"`
	// AdminHold is set while an admin holds the machine, with AdminNote as
	// the reason. The hold applies to whichever install is active.
	AdminHold bool   `db:"admin_hold" json:"admin_hold"`
	AdminNote string `db:"admin_note" json:"admin_note"`
	// DesiredVersion is the scav version an admin asked the machine to run,
	// empty when none was asked for.
	DesiredVersion string `db:"desired_version" json:"desired_version"`
}

func New(db *sqlx.DB, cfg Config) *Store {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Store{db: db, cfg: cfg, kick: make(chan struct{}, 1)}
}

func (s *Store) now() time.Time { return s.cfg.Now().UTC() }

// HashToken is how a join token is stored: hex SHA-256 of the whole token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return TokenPrefix + strings.ToLower(b32.EncodeToString(b)), nil
}

// newMachineID is 8 lowercase base32 characters, 40 random bits.
func newMachineID() (string, error) {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(b32.EncodeToString(b)), nil
}

// CreateMachine registers a machine for owner and returns it with its first join
// token. The token is returned only here; the store keeps its hash.
func (s *Store) CreateMachine(ctx context.Context, owner, class, team string) (Machine, string, error) {
	owner = NormalEmail(owner)
	if owner == "" {
		return Machine{}, "", fmt.Errorf("%w: owner required", ErrBadRequest)
	}
	if !slices.Contains(s.cfg.Classes, class) {
		return Machine{}, "", fmt.Errorf("%w: class %q is not configured", ErrBadRequest, class)
	}
	if err := s.checkTeam(team); err != nil {
		return Machine{}, "", err
	}
	m := Machine{OwnerEmail: owner, Class: class, Team: team, CreatedAt: s.now()}
	var token string
	err := s.withTx(ctx, func(tx *sqlx.Tx) error {
		for range 5 {
			id, err := newMachineID()
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx,
				"INSERT INTO machines (id, owner_email, class, team, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
				id, m.OwnerEmail, m.Class, m.Team, m.CreatedAt)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 1 {
				m.ID = id
				break
			}
		}
		if m.ID == "" {
			return errors.New("could not pick a free machine id")
		}
		var err error
		token, err = s.insertToken(ctx, tx, m.ID)
		return err
	})
	if err != nil {
		return Machine{}, "", err
	}
	return m, token, nil
}

// checkTeam accepts an empty team and any configured one.
func (s *Store) checkTeam(team string) error {
	if team != "" && !slices.Contains(s.cfg.Teams, team) {
		return fmt.Errorf("%w: team %q is not configured", ErrBadRequest, team)
	}
	return nil
}

// SetTeam gives a machine that is not retired a team, or none when team is empty.
// ErrNotFound means no such machine, or a retired one.
func (s *Store) SetTeam(ctx context.Context, machineID, team string) error {
	if err := s.checkTeam(team); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		"UPDATE machines SET team = ? WHERE id = ? AND retired_at IS NULL", team, machineID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAdminHold holds a machine that is not retired with note as the reason, or
// releases it when on is false. A machine with no active install keeps the hold
// for when one becomes active. ErrNotFound means no such machine, or a retired
// one.
func (s *Store) SetAdminHold(ctx context.Context, machineID, note string, on bool) error {
	var value any
	if on {
		value = note
	}
	res, err := s.db.ExecContext(ctx,
		"UPDATE machines SET admin_hold_note = ? WHERE id = ? AND retired_at IS NULL", value, machineID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDesiredVersion asks a machine that is not retired to run scav version
// ver. ErrNotFound means no such machine, or a retired one.
func (s *Store) SetDesiredVersion(ctx context.Context, machineID, ver string) error {
	res, err := s.db.ExecContext(ctx,
		"UPDATE machines SET desired_version = ? WHERE id = ? AND retired_at IS NULL", ver, machineID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDesiredVersionAll asks every machine that is not retired to run scav
// version ver, and returns how many it asked.
func (s *Store) SetDesiredVersionAll(ctx context.Context, ver string) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE machines SET desired_version = ? WHERE retired_at IS NULL", ver)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const settingGlobalHold = "global_hold"

// GlobalHold reports whether every team queue is held. With no setting stored
// it is off. A read that fails is an error, never off.
func (s *Store) GlobalHold(ctx context.Context) (bool, error) {
	var value string
	err := s.db.GetContext(ctx, &value, "SELECT value FROM settings WHERE key = ?", settingGlobalHold)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return value == "1", nil
}

// SetGlobalHold holds or releases every team queue.
func (s *Store) SetGlobalHold(ctx context.Context, on bool) error {
	value := "0"
	if on {
		value = "1"
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
		settingGlobalHold, value)
	return err
}

// NormalEmail is how an owner's email is stored: trimmed and lower case. Sign in
// keeps the email the identity provider gives, so owners are matched without
// regard to case.
func NormalEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Machine returns one machine, retired or not, with the state and node name of
// its newest install. ErrNotFound means no such machine.
func (s *Store) Machine(ctx context.Context, id string) (Machine, error) {
	var m Machine
	err := s.db.GetContext(ctx, &m, machineSelect+" WHERE m.id = ?", id)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	return m, err
}

// IssueToken returns a new join token for a machine that is not retired.
func (s *Store) IssueToken(ctx context.Context, machineID string) (string, error) {
	var token string
	err := s.withTx(ctx, func(tx *sqlx.Tx) error {
		var n int
		if err := tx.GetContext(ctx, &n,
			"SELECT COUNT(*) FROM machines WHERE id = ? AND retired_at IS NULL", machineID); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		var err error
		token, err = s.insertToken(ctx, tx, machineID)
		return err
	})
	return token, err
}

func (s *Store) insertToken(ctx context.Context, tx *sqlx.Tx, machineID string) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO join_tokens (hash, machine_id, expires_at) VALUES (?, ?, ?)",
		HashToken(token), machineID, s.now().Add(TokenTTL))
	if err != nil {
		return "", err
	}
	return token, nil
}

// machineSelect reads machines with the state and node name of each one's newest
// incarnation.
const machineSelect = `
	SELECT m.id, m.owner_email, m.class, m.team, m.created_at, m.retired_at,
		COALESCE(i.state, '') AS state, COALESCE(i.node_name, '') AS node_name,
		m.admin_hold_note IS NOT NULL AS admin_hold, COALESCE(m.admin_hold_note, '') AS admin_note,
		m.desired_version
	FROM machines m LEFT JOIN incarnations i ON i.machine_id = m.id
		AND i.seq = (SELECT MAX(seq) FROM incarnations WHERE machine_id = m.id)`

// Machines returns every machine, newest first.
func (s *Store) Machines(ctx context.Context) ([]Machine, error) {
	ms := []Machine{}
	err := s.db.SelectContext(ctx, &ms, machineSelect+" ORDER BY m.created_at DESC, m.id")
	return ms, err
}

// MachinesOf returns the machines owner registered, newest first.
func (s *Store) MachinesOf(ctx context.Context, owner string) ([]Machine, error) {
	ms := []Machine{}
	err := s.db.SelectContext(ctx, &ms,
		machineSelect+" WHERE lower(m.owner_email) = ? ORDER BY m.created_at DESC, m.id", NormalEmail(owner))
	return ms, err
}

// tokenMachine returns the machine a token belongs to, or ErrTokenInvalid when the
// token is unknown, used or expired, or its machine is retired.
func (s *Store) tokenMachine(ctx context.Context, q sqlx.QueryerContext, hash string) (string, error) {
	var row struct {
		MachineID string       `db:"machine_id"`
		ExpiresAt time.Time    `db:"expires_at"`
		UsedAt    sql.NullTime `db:"used_at"`
		RetiredAt sql.NullTime `db:"retired_at"`
	}
	err := sqlx.GetContext(ctx, q, &row, `
		SELECT t.machine_id, t.expires_at, t.used_at, m.retired_at
		FROM join_tokens t JOIN machines m ON m.id = t.machine_id
		WHERE t.hash = ?`, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTokenInvalid
	}
	if err != nil {
		return "", err
	}
	if row.UsedAt.Valid || row.RetiredAt.Valid || !s.now().Before(row.ExpiresAt) {
		return "", ErrTokenInvalid
	}
	return row.MachineID, nil
}

// Enrol trades a join token for what the machine needs to join, and records a
// pending incarnation. The machine's earlier pending or active incarnation, if
// any, is retired in the same transaction. Its cleanup is left to the Retirer,
// which the enrolment wakes, so the reply does not wait on k3s or the tailnet.
//
// The token is checked first, then the tailnet key and the bootstrap token are
// minted, then one transaction consumes the token, takes a pod range and inserts
// the incarnation. The minting stays outside the transaction because the database
// has a single connection, which a slow k3s call would hold. If minting fails, or
// the transaction does, the token stays unused; a key already minted is left to
// expire. Two requests racing with one token both pass the first check, but only
// one consumes it.
func (s *Store) Enrol(ctx context.Context, req joinproto.EnrolRequest) (*joinproto.EnrolResponse, error) {
	if s.cfg.Keys == nil || s.cfg.Bootstrap == nil {
		return nil, ErrNotReady
	}
	if _, err := joinproto.ParsePublicKey(req.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	if len(req.Hostname) > maxHostname || !hostnameRE.MatchString(req.Hostname) {
		return nil, fmt.Errorf("%w: hostname may hold only letters, digits, dots and hyphens", ErrBadRequest)
	}

	// The token comes first, so a replayed request is refused as a used token.
	hash := HashToken(req.Token)
	machineID, err := s.tokenMachine(ctx, s.db, hash)
	if err != nil {
		return nil, err
	}
	if err := keyFree(ctx, s.db, req.PublicKey); err != nil {
		return nil, err
	}
	if _, err := freePodRange(ctx, s.db); err != nil {
		return nil, err
	}

	key, keyID, err := s.cfg.Keys.NodeKeyID(ctx, false, []string{tailnet.TagNode}, TailnetKeyTTL)
	if err != nil {
		return nil, fmt.Errorf("minting tailnet key: %w", err)
	}
	k3sToken, k3sTokenID, err := s.cfg.Bootstrap.Create(ctx, BootstrapTTL, "scav enrol "+machineID)
	if err != nil {
		return nil, fmt.Errorf("minting bootstrap token: %w", err)
	}

	var replaced []tombstoned
	resp := &joinproto.EnrolResponse{
		MachineID:       machineID,
		TailnetKey:      key,
		ServerTailnetIP: s.cfg.ServerTailnetIP,
		K3sToken:        k3sToken,
		APIAddress:      joinproto.APIAddress,
		ControlURL:      s.cfg.ControlURL,
		PodMaxPIDs:      s.cfg.PodMaxPIDs,
		Reserve:         s.cfg.Reserve,
	}
	err = s.withTx(ctx, func(tx *sqlx.Tx) error {
		if _, err := s.tokenMachine(ctx, tx, hash); err != nil {
			return err
		}
		if err := keyFree(ctx, tx, req.PublicKey); err != nil {
			return err
		}
		now := s.now()
		res, err := tx.ExecContext(ctx,
			"UPDATE join_tokens SET used_at = ? WHERE hash = ? AND used_at IS NULL", now, hash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrTokenInvalid
		}

		var seq int
		if err := tx.GetContext(ctx, &seq,
			"SELECT COALESCE(MAX(seq), 0) + 1 FROM incarnations WHERE machine_id = ?", machineID); err != nil {
			return err
		}
		cidr, err := freePodRange(ctx, tx)
		if err != nil {
			return err
		}
		resp.NodeName = fmt.Sprintf("scav-%s-%d", machineID, seq)
		resp.PodCIDR = cidr

		// A new install replaces the old one: tombstone it with this commit.
		replaced, err = tombstone(ctx, tx, now, "machine_id = ?", machineID)
		if err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO incarnations
				(id, machine_id, seq, node_name, public_key, pod_cidr, hostname, bootstrap_token_id, tailnet_key_id, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
			uuid.NewString(), machineID, seq, resp.NodeName, req.PublicKey, cidr, req.Hostname, k3sTokenID, int64(keyID), now)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(replaced) > 0 {
		s.Kick()
	}
	return resp, nil
}

// keyFree returns ErrBadRequest when an incarnation already has key.
func keyFree(ctx context.Context, q sqlx.QueryerContext, key []byte) error {
	var n int
	if err := sqlx.GetContext(ctx, q, &n, "SELECT COUNT(*) FROM incarnations WHERE public_key = ?", key); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("%w: public key already enrolled", ErrBadRequest)
	}
	return nil
}

func (s *Store) withTx(ctx context.Context, fn func(*sqlx.Tx) error) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}
