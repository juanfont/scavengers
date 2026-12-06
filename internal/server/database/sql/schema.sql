-- Database schema for scav-server.
--
-- This file is the single source of truth for the schema. It is embedded into the
-- binary and applied on startup by squibble (github.com/tailscale/squibble) as the
-- `Current` schema.
--
-- Greenfield workflow (you are here): squibble brings any empty database up to match
-- this file exactly -- no migration rules required. Just edit the statements below
-- and restart. Keep every statement idempotent (CREATE TABLE/INDEX IF NOT EXISTS) so
-- re-applying is safe.
--
-- Evolving a schema that already holds data (later): squibble compares a hash of the
-- live database against this file and refuses to start on any drift it cannot explain.
-- At that point you register migration rules that transform the old schema into the
-- new one. See https://pkg.go.dev/github.com/tailscale/squibble for how to add them.
-- We are not there yet, so no migrations are defined.
--
-- Note: any table created at runtime by a library (e.g. the sqlitestore `sessions`
-- table) MUST be declared here too, otherwise it shows up as unexplained drift the
-- moment a second process (the worker, or a restarted server) opens the database.

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    profile_pic_url TEXT NOT NULL DEFAULT '',
    provider_identifier TEXT UNIQUE,
    is_admin INTEGER NOT NULL DEFAULT 0,
    last_login DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    modified_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    deleted_at DATETIME
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_provider_identifier ON users(provider_identifier);

-- Audit log table
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    actor_user_id TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    changes TEXT,
    ip_address TEXT,
    user_agent TEXT,
    FOREIGN KEY (actor_user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_resource ON audit_log(resource_type, resource_id);

-- Notifications table
CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    link TEXT,
    read INTEGER NOT NULL DEFAULT 0,
    read_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_id ON notifications(user_id);
CREATE INDEX IF NOT EXISTS idx_notifications_read ON notifications(user_id, read);

-- Sessions table. Managed here (rather than left to sqlitestore's lazy
-- CREATE TABLE IF NOT EXISTS) so squibble's schema digest stays stable: otherwise
-- the table appears at runtime and any second process opening the database (e.g.
-- the worker, or a restarted server) fails schema validation. The column
-- definitions must match github.com/michaeljs1990/sqlitestore exactly.
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    session_data LONGBLOB,
    created_on TIMESTAMP DEFAULT 0,
    modified_on TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_on TIMESTAMP DEFAULT 0
);

-- Add your application-specific tables below

-- Machines an owner has registered. A machine outlives its installs.
CREATE TABLE IF NOT EXISTS machines (
    id TEXT PRIMARY KEY,
    owner_email TEXT NOT NULL,
    class TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    retired_at DATETIME,
    team TEXT NOT NULL DEFAULT '',
    -- An admin hold keeps the machine from lending. NULL means no hold.
    admin_hold_note TEXT
);

CREATE INDEX IF NOT EXISTS idx_machines_owner ON machines(owner_email);

-- Join tokens, single use and short lived. Only the SHA-256 of a token is kept.
CREATE TABLE IF NOT EXISTS join_tokens (
    hash TEXT PRIMARY KEY,
    machine_id TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME,
    FOREIGN KEY (machine_id) REFERENCES machines(id)
);

CREATE INDEX IF NOT EXISTS idx_join_tokens_machine ON join_tokens(machine_id);

-- One row per install of a machine. state is pending, active or retired. An
-- incarnation holds its pod range until released_at is set, which happens once
-- every retirement step is done; only then may another incarnation take the range.
CREATE TABLE IF NOT EXISTS incarnations (
    id TEXT PRIMARY KEY,
    machine_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    node_name TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL UNIQUE,
    pod_cidr TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    bootstrap_token_id TEXT NOT NULL DEFAULT '',
    -- Headscale id of the pre-auth key minted at enrolment; 0 when none is
    -- recorded. Retirement revokes it and expires every node it registered.
    tailnet_key_id INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'retired')),
    created_at DATETIME NOT NULL,
    approved_at DATETIME,
    tombstoned_at DATETIME,
    released_at DATETIME,
    UNIQUE (machine_id, seq),
    FOREIGN KEY (machine_id) REFERENCES machines(id)
);

CREATE INDEX IF NOT EXISTS idx_incarnations_state ON incarnations(state);
-- No two unreleased incarnations hold the same pod range.
CREATE UNIQUE INDEX IF NOT EXISTS idx_incarnations_pod_cidr_held ON incarnations(pod_cidr) WHERE released_at IS NULL;

-- Retirement steps done, one row per step: delete_node, expire_tailnet,
-- delete_token, then release_range, which sets the incarnation's released_at.
-- A retirement that stops halfway resumes at the first step without a row.
CREATE TABLE IF NOT EXISTS retire_steps (
    incarnation_id TEXT NOT NULL,
    step TEXT NOT NULL,
    done_at DATETIME NOT NULL,
    PRIMARY KEY (incarnation_id, step),
    FOREIGN KEY (incarnation_id) REFERENCES incarnations(id)
);

-- Server wide settings, one row each. global_hold is 1 while every team
-- queue is held.
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
