//! SQLite (WAL) persistence. ARCHITECTURE §7.
//!
//! The DB maps where the user's secrets live, so the file is created 0600 and
//! everything stored passes through [`redact`] first.

#![forbid(unsafe_code)]

pub mod query;
pub mod redact;

use anyhow::{bail, Context, Result};
use lk_schema::{Actor, Confidence, Event, Finding, Severity, TsMs};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub const DEFAULT_DB_PATH: &str = "/Library/Application Support/Leakky/leakky.db";

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/001_init.sql"),
    include_str!("../migrations/002_finding_steps.sql"),
    include_str!("../migrations/003_mute_expiry_audit.sql"),
    include_str!("../migrations/004_rename_rule_ids.sql"),
];

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy)]
pub struct Retention {
    pub events_ms: i64,
    pub findings_ms: i64,
    pub alerts_ms: i64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            events_ms: 7 * DAY_MS,
            findings_ms: 90 * DAY_MS,
            alerts_ms: 365 * DAY_MS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertStatus {
    Open,
    Ack,
    Muted,
}

impl AlertStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "ack" => Some(Self::Ack),
            "muted" => Some(Self::Muted),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AlertStatus::Open => "open",
            AlertStatus::Ack => "ack",
            AlertStatus::Muted => "muted",
        }
    }
}

/// A dashboard (or other) request to change an alert's status.
#[derive(Debug, Clone, Copy)]
pub struct StatusChange<'a> {
    pub status: AlertStatus,
    /// For `Muted`: when the mute ends (None = no end date).
    pub muted_until: Option<TsMs>,
    pub now: TsMs,
    /// Who asked, for the audit log.
    pub client: &'a str,
}

fn audit(
    tx: &rusqlite::Transaction,
    now: TsMs,
    alert_id: i64,
    action: &str,
    muted_until: Option<TsMs>,
    client: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO alert_audit (ts, alert_id, actor_key, rule_id, title, action, muted_until, client)
         SELECT ?1, id, actor_key, rule_id, title, ?2, ?3, ?4 FROM alerts WHERE id = ?5",
        params![now, action, muted_until, client, alert_id],
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub finding_id: i64,
    /// None for `info` findings: they are kept for the timeline but don't
    /// open alerts (ARCHITECTURE §6.4: info is UI-only).
    pub alert_id: Option<i64>,
    /// First finding of a new alert: what the notifier should act on.
    pub new_alert: bool,
    pub muted: bool,
}

#[derive(Debug, Clone)]
pub struct AlertRow {
    pub id: i64,
    pub actor_key: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub first_ts: TsMs,
    pub last_ts: TsMs,
    pub count: i64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PruneStats {
    pub events: usize,
    pub findings: usize,
    pub alerts: usize,
}

pub struct Store {
    conn: Connection,
}

fn json_str<T: serde::Serialize>(v: &T) -> String {
    // Unit enums serialize as "high"; strip the quotes.
    serde_json::to_string(v)
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned()
}

fn actor_kind(a: &Actor) -> String {
    serde_json::to_value(a)
        .ok()
        .and_then(|v| v["kind"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl Store {
    /// Open (creating if needed) the DB at `path`. A new DB is 0600; an
    /// existing one keeps group read (the dashboard's group, see
    /// `leakky::dashboard`) but never group/other write or other read.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Create with 0600 before SQLite touches it; SQLite gives the
            // -wal/-shm files the same mode as the main file.
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)?;
            let mode = f.metadata()?.permissions().mode() & 0o777;
            let safe = mode & 0o640;
            if safe != mode {
                f.set_permissions(std::fs::Permissions::from_mode(safe))?;
            }
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    /// Open an existing DB for reading only (the dashboard's connection;
    /// WAL lets it read while the daemon writes).
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let s = Self { conn };
        let v = s.schema_version()?;
        if v != MIGRATIONS.len() {
            bail!(
                "{} has schema v{v}; this binary expects v{}",
                path.display(),
                MIGRATIONS.len()
            );
        }
        Ok(s)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mut s = Self { conn };
        s.migrate()?;
        Ok(s)
    }

    pub fn schema_version(&self) -> Result<usize> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? as usize)
    }

    fn migrate(&mut self) -> Result<()> {
        let have = self.schema_version()?;
        if have > MIGRATIONS.len() {
            bail!(
                "database schema v{have} is newer than this binary (v{})",
                MIGRATIONS.len()
            );
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)
                .with_context(|| format!("migration {:03}", i + 1))?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Store a (redacted copy of the) event. Returns its id.
    pub fn insert_event(&self, ev: &Event) -> Result<i64> {
        let mut ev = ev.clone();
        redact::redact_event(&mut ev);
        let (actor_key, confidence) = match &ev.attribution {
            Some(a) => (Some(a.actor.key()), Some(json_str(&a.confidence))),
            None => (None, None),
        };
        let kind = serde_json::to_value(&ev.kind)?["type"]
            .as_str()
            .unwrap_or("?")
            .to_owned();
        self.conn.execute(
            "INSERT INTO events (ts, source, kind, pid, exe, actor_key, confidence, json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![ev.ts, json_str(&ev.source), kind, ev.process.pid, ev.process.exe, actor_key, confidence, serde_json::to_string(&ev)?],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn upsert_actor(&self, actor: &Actor, ts: TsMs, risk: f64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO actors (key, kind, json, first_seen, last_seen, risk) VALUES (?1,?2,?3,?4,?4,?5)
             ON CONFLICT(key) DO UPDATE SET json = excluded.json, last_seen = max(last_seen, excluded.last_seen),
                                            risk = excluded.risk",
            params![actor.key(), actor_kind(actor), serde_json::to_string(actor)?, ts, risk],
        )?;
        Ok(())
    }

    /// Insert a finding and fold it into its alert (one active alert per
    /// actor + rule). `event_id` links the event that triggered it.
    pub fn record_finding(&mut self, f: &Finding, event_id: Option<i64>) -> Result<Recorded> {
        let tx = self.conn.transaction()?;
        let actor_key = f.actor.key();
        let sev = json_str(&f.severity);
        let rank = f.severity as i64;
        // Steps are full events: redact their argv like any stored event.
        let steps_json = if f.steps.is_empty() {
            None
        } else {
            let mut steps = f.steps.clone();
            steps.iter_mut().for_each(redact::redact_event);
            Some(serde_json::to_string(&steps)?)
        };
        let (alert_id, new_alert, muted) = if f.severity == Severity::Info {
            (None, false, false)
        } else {
            let existing: Option<(i64, String, Option<TsMs>)> = tx
            .query_row(
                "SELECT id, status, muted_until FROM alerts WHERE actor_key = ?1 AND rule_id = ?2 AND status != 'ack'",
                params![actor_key, f.rule_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
            match existing {
                Some((id, mut status, until)) => {
                    // A mute that has run out: this finding shows again.
                    if status == "muted" && until.is_some_and(|u| u <= f.ts) {
                        audit(&tx, f.ts, id, "mute_expired", until, "leakky")?;
                        tx.execute(
                            "UPDATE alerts SET status = 'open', muted_until = NULL, muted_at = NULL WHERE id = ?1",
                            [id],
                        )?;
                        status = "open".into();
                    }
                    tx.execute(
                        "UPDATE alerts SET last_ts = max(last_ts, ?2), count = count + 1,
                        severity = CASE WHEN ?4 > sev_rank THEN ?3 ELSE severity END,
                        sev_rank = max(sev_rank, ?4)
                     WHERE id = ?1",
                        params![id, f.ts, sev, rank],
                    )?;
                    (Some(id), false, status == "muted")
                }
                None => {
                    tx.execute(
                    "INSERT INTO alerts (actor_key, rule_id, title, severity, sev_rank, first_ts, last_ts)
                     VALUES (?1,?2,?3,?4,?5,?6,?6)",
                    params![actor_key, f.rule_id, f.title, sev, rank, f.ts],
                )?;
                    (Some(tx.last_insert_rowid()), true, false)
                }
            }
        };
        tx.execute(
            "INSERT INTO findings (ts, rule_id, title, severity, sev_rank, actor_key, confidence, detail, tags, alert_id, steps)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                f.ts,
                f.rule_id,
                f.title,
                sev,
                rank,
                actor_key,
                json_str(&f.confidence),
                redact::redact_str(&f.detail),
                serde_json::to_string(&f.tags)?,
                alert_id,
                steps_json
            ],
        )?;
        let finding_id = tx.last_insert_rowid();
        let ids = event_id.into_iter().chain(f.event_ids.iter().copied());
        for eid in ids {
            tx.execute(
                "INSERT OR IGNORE INTO finding_events (finding_id, event_id) VALUES (?1, ?2)",
                params![finding_id, eid],
            )?;
        }
        tx.commit()?;
        Ok(Recorded {
            finding_id,
            alert_id,
            new_alert,
            muted,
        })
    }

    /// Change an alert's status (dashboard Dismiss / Mute / Undo). Returns the
    /// id of the alert actually changed.
    ///
    /// Only one alert per (actor, rule) may be open or muted at a time. If this
    /// one was dismissed and a newer active alert exists for the same pair,
    /// muting applies to that newer alert and reopening is a no-op on it.
    ///
    /// Every real change is written to the append-only `alert_audit` table.
    pub fn set_alert_status(&mut self, alert_id: i64, ch: StatusChange) -> Result<i64> {
        let status = ch.status;
        let tx = self.conn.transaction()?;
        let (actor, rule, current): (String, String, String) = tx
            .query_row(
                "SELECT actor_key, rule_id, status FROM alerts WHERE id = ?1",
                [alert_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .with_context(|| format!("no alert {alert_id}"))?;
        let mut target = alert_id;
        if current == "ack" && status != AlertStatus::Ack {
            let active: Option<i64> = tx
                .query_row(
                    "SELECT id FROM alerts WHERE actor_key = ?1 AND rule_id = ?2 AND status != 'ack'",
                    params![actor, rule],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(a) = active {
                target = a;
                if status == AlertStatus::Open {
                    tx.commit()?;
                    return Ok(target);
                }
            }
        }
        let before: String =
            tx.query_row("SELECT status FROM alerts WHERE id = ?1", [target], |r| {
                r.get(0)
            })?;
        let action = match (before.as_str(), status) {
            (_, AlertStatus::Ack) if before != "ack" => Some("dismiss"),
            (_, AlertStatus::Muted) => Some("mute"),
            ("ack", AlertStatus::Open) => Some("undo_dismiss"),
            ("muted", AlertStatus::Open) => Some("unmute"),
            _ => None,
        };
        let until = (status == AlertStatus::Muted)
            .then_some(ch.muted_until)
            .flatten();
        let muted_at = (status == AlertStatus::Muted).then_some(ch.now);
        tx.execute(
            "UPDATE alerts SET status = ?2, muted_until = ?3, muted_at = ?4 WHERE id = ?1",
            params![target, status.as_str(), until, muted_at],
        )?;
        if let Some(action) = action {
            audit(&tx, ch.now, target, action, until, ch.client)?;
        }
        tx.commit()?;
        Ok(target)
    }

    /// End mutes whose time is up. An alert that kept happening while muted
    /// comes back as open (so you see what you missed); a quiet one is
    /// filed as dismissed. Returns the alerts changed.
    pub fn expire_mutes(&mut self, now: TsMs) -> Result<Vec<i64>> {
        let tx = self.conn.transaction()?;
        let due: Vec<(i64, Option<TsMs>)> = {
            let mut st = tx.prepare(
                "SELECT id, muted_until FROM alerts WHERE status = 'muted' AND muted_until IS NOT NULL AND muted_until <= ?1",
            )?;
            let rows = st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (id, until) in &due {
            audit(&tx, now, *id, "mute_expired", *until, "leakky")?;
            tx.execute(
                "UPDATE alerts SET status = CASE WHEN last_ts > coalesce(muted_at, 0) THEN 'open' ELSE 'ack' END,
                    muted_until = NULL, muted_at = NULL WHERE id = ?1",
                [id],
            )?;
        }
        tx.commit()?;
        Ok(due.into_iter().map(|(id, _)| id).collect())
    }

    pub fn save_baseline(&self, actor_key: &str, json: &str, ts: TsMs) -> Result<()> {
        self.conn.execute(
            "INSERT INTO baselines (actor_key, version, json, updated_at) VALUES (?1, 1, ?2, ?3)
             ON CONFLICT(actor_key, version) DO UPDATE SET json = excluded.json, updated_at = excluded.updated_at",
            params![actor_key, json, ts],
        )?;
        Ok(())
    }

    pub fn delete_baseline(&self, actor_key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM baselines WHERE actor_key = ?1", [actor_key])?;
        Ok(())
    }

    pub fn load_baselines(&self) -> Result<Vec<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT actor_key, json FROM baselines WHERE version = 1")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Record an inventory change in the `inventory` table.
    pub fn record_inventory(
        &self,
        item: &lk_schema::InventoryItem,
        change: lk_schema::Change,
        ts: TsMs,
    ) -> Result<()> {
        let path = item.path.clone().unwrap_or_default();
        if change == lk_schema::Change::Removed {
            self.conn.execute(
                "UPDATE inventory SET removed_at = ?5, last_seen = ?5
                 WHERE item_type = ?1 AND host = ?2 AND item_id = ?3 AND path = ?4",
                params![item.item_type, item.host, item.id, path, ts],
            )?;
        } else {
            self.conn.execute(
                "INSERT INTO inventory (item_type, host, item_id, version, path, first_seen, last_seen)
                 VALUES (?1,?2,?3,?4,?5,?6,?6)
                 ON CONFLICT(item_type, host, item_id, path) DO UPDATE SET
                    version = excluded.version, last_seen = excluded.last_seen, removed_at = NULL",
                params![item.item_type, item.host, item.id, item.version, path, ts],
            )?;
        }
        Ok(())
    }

    pub fn upsert_endpoint(&self, remote: &str, host: Option<&str>, ts: TsMs) -> Result<()> {
        self.conn.execute(
            "INSERT INTO endpoints (remote, host, first_seen, last_seen) VALUES (?1,?2,?3,?3)
             ON CONFLICT(remote) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen),
                                               host = coalesce(excluded.host, host)",
            params![remote, host, ts],
        )?;
        Ok(())
    }

    /// Alerts not acked, worst first.
    pub fn active_alerts(&self) -> Result<Vec<AlertRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, actor_key, rule_id, title, severity, status, first_ts, last_ts, count
             FROM alerts WHERE status != 'ack' ORDER BY sev_rank DESC, last_ts DESC",
        )?;
        let rows = st.query_map([], |r| {
            Ok(AlertRow {
                id: r.get(0)?,
                actor_key: r.get(1)?,
                rule_id: r.get(2)?,
                title: r.get(3)?,
                severity: r.get(4)?,
                status: r.get(5)?,
                first_ts: r.get(6)?,
                last_ts: r.get(7)?,
                count: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn count(&self, table: &str) -> Result<i64> {
        const TABLES: &[&str] = &[
            "events",
            "actors",
            "baselines",
            "alerts",
            "findings",
            "finding_events",
            "endpoints",
            "inventory",
        ];
        if !TABLES.contains(&table) {
            bail!("unknown table {table}");
        }
        Ok(self
            .conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?)
    }

    /// Apply retention relative to `now`.
    pub fn prune(&self, now: TsMs, r: Retention) -> Result<PruneStats> {
        Ok(PruneStats {
            events: self
                .conn
                .execute("DELETE FROM events WHERE ts < ?1", [now - r.events_ms])?,
            findings: self
                .conn
                .execute("DELETE FROM findings WHERE ts < ?1", [now - r.findings_ms])?,
            alerts: self
                .conn
                .execute("DELETE FROM alerts WHERE last_ts < ?1", [now - r.alerts_ms])?,
        })
    }
}

/// Severity/confidence helpers for callers that print rows.
pub fn severity_str(s: Severity) -> String {
    json_str(&s)
}

pub fn confidence_str(c: Confidence) -> String {
    json_str(&c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lk_schema::{EventKind, ProcessRef, Source, SCHEMA_VERSION};

    fn finding(rule: &str, sev: Severity, ts: TsMs) -> Finding {
        Finding {
            rule_id: rule.into(),
            title: "t".into(),
            severity: sev,
            ts,
            actor: Actor::AiAgent {
                name: "claude-code".into(),
            },
            confidence: Confidence::High,
            detail: "exec curl -H Authorization: Bearer abcdefghijklmnop123".into(),
            tags: vec!["x".into()],
            event_ids: vec![],
            steps: vec![],
        }
    }

    fn event(ts: TsMs) -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts,
            source: Source::Replay,
            process: ProcessRef {
                pid: 1,
                ..Default::default()
            },
            kind: EventKind::ProcessExec {
                child: ProcessRef {
                    pid: 1,
                    args: vec!["gh".into(), "--token".into(), "secretvalue".into()],
                    ..Default::default()
                },
                dyld_env: vec![],
            },
            attribution: None,
        }
    }

    #[test]
    fn migrates_once() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.schema_version().unwrap(), MIGRATIONS.len());
    }

    #[test]
    fn events_are_redacted_and_linked() {
        let mut s = Store::open_in_memory().unwrap();
        let id = s.insert_event(&event(5)).unwrap();
        let json: String = s
            .conn
            .query_row("SELECT json FROM events WHERE id = ?1", [id], |r| r.get(0))
            .unwrap();
        assert!(!json.contains("secretvalue"), "{json}");
        let mut f = finding("R", Severity::High, 5);
        f.steps = vec![event(4), event(5)]; // argv holds `--token secretvalue`
        let rec = s.record_finding(&f, Some(id)).unwrap();
        let steps: String = s
            .conn
            .query_row(
                "SELECT steps FROM findings WHERE id = ?1",
                [rec.finding_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            steps.contains("--token") && !steps.contains("secretvalue"),
            "{steps}"
        );
        let detail: String = s
            .conn
            .query_row(
                "SELECT detail FROM findings WHERE id = ?1",
                [rec.finding_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!detail.contains("abcdefghijklmnop123"));
        assert_eq!(s.count("finding_events").unwrap(), 1);
    }

    fn ch(status: AlertStatus) -> StatusChange<'static> {
        StatusChange {
            status,
            muted_until: None,
            now: 0,
            client: "test",
        }
    }

    fn audit_actions(s: &Store) -> Vec<String> {
        let mut st = s
            .conn
            .prepare("SELECT action FROM alert_audit ORDER BY id")
            .unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    #[test]
    fn mutes_expire_and_everything_is_audited() {
        let mut s = Store::open_in_memory().unwrap();
        let a = s
            .record_finding(&finding("R", Severity::Medium, 1_000), None)
            .unwrap()
            .alert_id
            .unwrap();
        let mute = |until| StatusChange {
            status: AlertStatus::Muted,
            muted_until: Some(until),
            now: 2_000,
            client: "dashboard (test)",
        };
        s.set_alert_status(a, mute(10_000)).unwrap();
        // still muted before the end...
        assert!(
            s.record_finding(&finding("R", Severity::Medium, 5_000), None)
                .unwrap()
                .muted
        );
        // ...and shown again after it
        let r = s
            .record_finding(&finding("R", Severity::Medium, 11_000), None)
            .unwrap();
        assert!(!r.muted && r.alert_id == Some(a));
        assert_eq!(audit_actions(&s), ["mute", "mute_expired"]);

        // expiry sweep: quiet while muted → dismissed; busy → open
        s.set_alert_status(
            a,
            StatusChange {
                now: 20_000,
                ..mute(30_000)
            },
        )
        .unwrap();
        assert!(s.expire_mutes(29_999).unwrap().is_empty());
        assert_eq!(s.expire_mutes(30_000).unwrap(), [a]);
        assert_eq!(
            s.alert(a).unwrap().unwrap().0.status,
            "ack",
            "nothing happened while muted"
        );

        let b = s
            .record_finding(&finding("R", Severity::Medium, 31_000), None)
            .unwrap()
            .alert_id
            .unwrap();
        s.set_alert_status(
            b,
            StatusChange {
                now: 32_000,
                ..mute(40_000)
            },
        )
        .unwrap();
        s.record_finding(&finding("R", Severity::Medium, 35_000), None)
            .unwrap();
        s.expire_mutes(40_000).unwrap();
        assert_eq!(
            s.alert(b).unwrap().unwrap().0.status,
            "open",
            "it kept happening"
        );

        s.set_alert_status(b, ch(AlertStatus::Ack)).unwrap();
        s.set_alert_status(b, ch(AlertStatus::Ack)).unwrap(); // no-op, not audited
        s.set_alert_status(b, ch(AlertStatus::Open)).unwrap();
        assert_eq!(
            audit_actions(&s),
            [
                "mute",
                "mute_expired",
                "mute",
                "mute_expired",
                "mute",
                "mute_expired",
                "dismiss",
                "undo_dismiss"
            ]
        );
        // append-only
        assert!(s.conn.execute("DELETE FROM alert_audit", []).is_err());
        assert!(s
            .conn
            .execute("UPDATE alert_audit SET action = 'x'", [])
            .is_err());
    }

    #[test]
    fn old_rule_ids_are_renamed_on_upgrade() {
        // A DB at schema 3 with LeakGuard-era ids, a mute and history.
        let conn = Connection::open_in_memory().unwrap();
        for sql in &MIGRATIONS[..3] {
            conn.execute_batch(sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 3).unwrap();
        conn.execute_batch(
            "INSERT INTO alerts (id, actor_key, rule_id, title, severity, sev_rank, status, first_ts, last_ts)
               VALUES (1, 'agent:claude-code', 'LG-FILE-001', 't', 'high', 3, 'muted', 1, 1);
             INSERT INTO alert_audit (ts, alert_id, actor_key, rule_id, title, action, client)
               VALUES (1, 1, 'agent:a', 'LG-FILE-001', 't', 'mute', 'x');
             INSERT INTO baselines (actor_key, version, json, updated_at)
               VALUES ('agent:a', 1, '{\"path_classes\":[\"LG-FILE-001\"]}', 1);",
        )
        .unwrap();
        let mut s = Store::init(conn).unwrap();
        let rule: String = s
            .conn
            .query_row("SELECT rule_id FROM alerts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rule, "LK-FILE-001");
        let audited: String = s
            .conn
            .query_row("SELECT rule_id FROM alert_audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audited, "LK-FILE-001");
        assert!(s.load_baselines().unwrap()[0].1.contains("LK-FILE-001"));
        // the mute still applies to new findings under the new id
        assert!(
            s.record_finding(&finding("LK-FILE-001", Severity::High, 2), None)
                .unwrap()
                .muted
        );
        // and the audit log is append-only again
        assert!(s
            .conn
            .execute("UPDATE alert_audit SET action = 'x'", [])
            .is_err());
    }

    #[test]
    fn findings_group_into_alerts() {
        let mut s = Store::open_in_memory().unwrap();
        let a = s
            .record_finding(&finding("R", Severity::Medium, 1), None)
            .unwrap();
        assert!(a.new_alert);
        let b = s
            .record_finding(&finding("R", Severity::High, 2), None)
            .unwrap();
        assert_eq!((b.alert_id, b.new_alert), (a.alert_id, false));
        let rows = s.active_alerts().unwrap();
        assert_eq!(
            (rows.len(), rows[0].count, rows[0].severity.as_str()),
            (1, 2, "high")
        );

        s.set_alert_status(a.alert_id.unwrap(), ch(AlertStatus::Muted))
            .unwrap();
        assert!(
            s.record_finding(&finding("R", Severity::High, 3), None)
                .unwrap()
                .muted
        );
        s.set_alert_status(a.alert_id.unwrap(), ch(AlertStatus::Ack))
            .unwrap();
        let c = s
            .record_finding(&finding("R", Severity::High, 4), None)
            .unwrap();
        assert!(c.new_alert && c.alert_id != a.alert_id);

        // Undo-dismiss on the old alert can't create a second active alert:
        // reopening is a no-op on the newer one, muting mutes the newer one.
        let (old, new) = (a.alert_id.unwrap(), c.alert_id.unwrap());
        assert_eq!(s.set_alert_status(old, ch(AlertStatus::Open)).unwrap(), new);
        assert_eq!(
            s.set_alert_status(old, ch(AlertStatus::Muted)).unwrap(),
            new
        );
        assert!(
            s.record_finding(&finding("R", Severity::High, 5), None)
                .unwrap()
                .muted
        );
        assert_eq!(s.set_alert_status(new, ch(AlertStatus::Open)).unwrap(), new);
        assert!(s.set_alert_status(9999, ch(AlertStatus::Ack)).is_err());
    }

    #[test]
    fn info_findings_open_no_alert() {
        let mut s = Store::open_in_memory().unwrap();
        let r = s
            .record_finding(&finding("BASE", Severity::Info, 1), None)
            .unwrap();
        assert_eq!((r.alert_id, r.new_alert), (None, false));
        assert_eq!(
            (s.count("findings").unwrap(), s.count("alerts").unwrap()),
            (1, 0)
        );
    }

    #[test]
    fn prune_respects_retention() {
        let mut s = Store::open_in_memory().unwrap();
        let old = s.insert_event(&event(0)).unwrap();
        s.insert_event(&event(8 * DAY_MS)).unwrap();
        s.record_finding(&finding("R", Severity::Low, 0), Some(old))
            .unwrap();
        let st = s.prune(8 * DAY_MS, Retention::default()).unwrap();
        assert_eq!(
            st,
            PruneStats {
                events: 1,
                findings: 0,
                alerts: 0
            }
        );
        // link cascaded away, finding kept
        assert_eq!(
            (
                s.count("finding_events").unwrap(),
                s.count("findings").unwrap()
            ),
            (0, 1)
        );
    }

    #[test]
    fn file_db_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lk-store-test-{}", std::process::id()));
        let path = dir.join("t.db");
        let s = Store::open(&path).unwrap();
        s.insert_event(&event(1)).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        drop(s);
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(mode, 0o600);
    }
}
