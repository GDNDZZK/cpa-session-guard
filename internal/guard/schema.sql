PRAGMA user_version = 1;

-- All instants are UTC Unix microseconds.
CREATE TABLE flagged_sessions (
    id INTEGER PRIMARY KEY,
    session_hash BLOB NOT NULL CHECK (length(session_hash) = 32),
    model TEXT NOT NULL,
    system_hash BLOB NOT NULL CHECK (length(system_hash) = 32),
    first_request_id TEXT NOT NULL,
    first_code TEXT NOT NULL,
    first_source TEXT NOT NULL,
    first_status INTEGER NOT NULL,
    flagged_at INTEGER NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 1,
    last_observed_at INTEGER NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at INTEGER,
    UNIQUE (session_hash, model, system_hash)
) STRICT;

CREATE TABLE context_versions (
    id INTEGER PRIMARY KEY,
    flag_id INTEGER NOT NULL REFERENCES flagged_sessions,
    context_hash BLOB NOT NULL CHECK (length(context_hash) = 32),
    first_request_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    incomplete INTEGER NOT NULL,
    UNIQUE (flag_id, context_hash)
) STRICT;
CREATE INDEX first_context ON context_versions (flag_id, id);

CREATE TABLE audit_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER UNIQUE NOT NULL REFERENCES context_versions,
    created_at INTEGER NOT NULL,
    format INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
) STRICT;
CREATE INDEX snapshot_fifo ON audit_snapshots (created_at, id);

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    flag_id INTEGER REFERENCES flagged_sessions,
    version_id INTEGER REFERENCES context_versions,
    target_version_id INTEGER,
    request_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    code TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    changed INTEGER NOT NULL DEFAULT 0,
    actor TEXT NOT NULL DEFAULT '',
    preview_hash BLOB,
    result TEXT NOT NULL DEFAULT 'success'
) STRICT;
CREATE INDEX event_time ON audit_events (at, id);
CREATE INDEX latest_preview ON audit_events (actor, id) WHERE preview_hash IS NOT NULL;
CREATE UNIQUE INDEX event_request ON audit_events (request_id)
    WHERE event_type IN ('flag', 'repeat', 'hit');
CREATE TRIGGER immutable_events BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER permanent_events BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TABLE guard_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL CHECK (revision > 0),
    mode TEXT NOT NULL CHECK (mode IN ('block', 'warning')),
    warning TEXT NOT NULL,
    max_snapshots INTEGER NOT NULL CHECK (max_snapshots > 0),
    key_check BLOB NOT NULL
) STRICT;
