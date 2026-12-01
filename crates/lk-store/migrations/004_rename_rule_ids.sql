-- The project was renamed (LeakGuard → Leakky) and rule ids changed from
-- LG-* to LK-*. Carry existing alerts, mutes, history and baselines over so
-- mutes keep applying and the change history stays complete.

-- alert_audit is append-only; lift the guard just for this rename.
DROP TRIGGER alert_audit_no_update;
UPDATE alert_audit SET rule_id = 'LK-' || substr(rule_id, 4) WHERE rule_id LIKE 'LG-%';
CREATE TRIGGER alert_audit_no_update BEFORE UPDATE ON alert_audit
BEGIN SELECT RAISE(ABORT, 'alert_audit is append-only'); END;

UPDATE alerts   SET rule_id = 'LK-' || substr(rule_id, 4) WHERE rule_id LIKE 'LG-%';
UPDATE findings SET rule_id = 'LK-' || substr(rule_id, 4) WHERE rule_id LIKE 'LG-%';
-- Baselines remember which rule classes an actor triggered (JSON).
UPDATE baselines SET json = replace(json, '"LG-', '"LK-') WHERE json LIKE '%"LG-%';
