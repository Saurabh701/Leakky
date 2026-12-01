-- Leakky schema v1. See docs/ARCHITECTURE.md §7.
-- Timestamps are epoch milliseconds. JSON columns hold lk_schema types.
-- Retention (applied by Store::prune): events 7d, findings 90d, alerts 1y.

-- Normalized events that survived the pre-filter. Args are redacted before insert.
CREATE TABLE events (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    source      TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    pid         INTEGER NOT NULL,
    exe         TEXT,
    actor_key   TEXT,
    confidence  TEXT,
    json        TEXT    NOT NULL
);
CREATE INDEX events_ts    ON events (ts);
CREATE INDEX events_actor ON events (actor_key, ts);

-- Stable actor identities (Actor::key()).
CREATE TABLE actors (
    key         TEXT PRIMARY KEY,
    kind        TEXT    NOT NULL,
    json        TEXT    NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    risk        REAL    NOT NULL DEFAULT 0
);

-- Learned per-actor sets (baseline::ActorBaseline as JSON), versioned.
CREATE TABLE baselines (
    actor_key   TEXT    NOT NULL,
    version     INTEGER NOT NULL DEFAULT 1,
    json        TEXT    NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (actor_key, version)
);

-- Grouped findings: one active alert per (actor, rule). Acking closes it;
-- the next finding opens a new one. Muted alerts keep absorbing findings.
CREATE TABLE alerts (
    id          INTEGER PRIMARY KEY,
    actor_key   TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    sev_rank    INTEGER NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'ack', 'muted')),
    first_ts    INTEGER NOT NULL,
    last_ts     INTEGER NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX alerts_active ON alerts (actor_key, rule_id) WHERE status != 'ack';
CREATE INDEX alerts_last ON alerts (last_ts);

-- Detector outputs.
CREATE TABLE findings (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    rule_id     TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    sev_rank    INTEGER NOT NULL,
    actor_key   TEXT    NOT NULL,
    confidence  TEXT    NOT NULL,
    detail      TEXT    NOT NULL,
    tags        TEXT    NOT NULL,  -- JSON array
    alert_id    INTEGER REFERENCES alerts (id) ON DELETE SET NULL
);
CREATE INDEX findings_ts    ON findings (ts);
CREATE INDEX findings_actor ON findings (actor_key, ts);

-- Finding → supporting events. Events expire before findings do, so links
-- cascade away while the finding (and its detail text) remains.
CREATE TABLE finding_events (
    finding_id  INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    event_id    INTEGER NOT NULL REFERENCES events (id)   ON DELETE CASCADE,
    PRIMARY KEY (finding_id, event_id)
);
CREATE INDEX finding_events_event ON finding_events (event_id);

-- Remote endpoint dictionary.
CREATE TABLE endpoints (
    id          INTEGER PRIMARY KEY,
    remote      TEXT    NOT NULL UNIQUE,
    host        TEXT,
    asn         TEXT,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);

-- Installed IDE extensions / MCP servers / browser extensions.
CREATE TABLE inventory (
    id          INTEGER PRIMARY KEY,
    item_type   TEXT    NOT NULL,
    host        TEXT    NOT NULL,
    item_id     TEXT    NOT NULL,
    version     TEXT,
    path        TEXT,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    removed_at  INTEGER,
    UNIQUE (item_type, host, item_id, path)
);
