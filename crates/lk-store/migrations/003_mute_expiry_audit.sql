-- Mutes can expire, and every dismiss / mute / unmute is written to an
-- append-only audit log. Anything that gets dashboard access could otherwise
-- hide alerts without a trace; this way it at least leaves one.
ALTER TABLE alerts ADD COLUMN muted_until INTEGER; -- NULL while muted = no end date
ALTER TABLE alerts ADD COLUMN muted_at INTEGER;

CREATE TABLE alert_audit (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    alert_id    INTEGER NOT NULL,
    actor_key   TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    -- dismiss | undo_dismiss | mute | unmute | mute_expired
    action      TEXT    NOT NULL,
    muted_until INTEGER,
    -- who did it: "dashboard (<browser>)" or "leakky" for expiry
    client      TEXT    NOT NULL
);
CREATE INDEX alert_audit_ts ON alert_audit (ts);

CREATE TRIGGER alert_audit_no_update BEFORE UPDATE ON alert_audit
BEGIN SELECT RAISE(ABORT, 'alert_audit is append-only'); END;
CREATE TRIGGER alert_audit_no_delete BEFORE DELETE ON alert_audit
BEGIN SELECT RAISE(ABORT, 'alert_audit is append-only'); END;
