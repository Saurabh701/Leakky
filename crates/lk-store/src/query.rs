//! Read-only queries for the dashboard (ARCHITECTURE §8).
//!
//! An event's *criticality* is the highest severity among the findings
//! linked to it (`finding_events`); events without findings have none.

use crate::Store;
use anyhow::Result;
use lk_schema::TsMs;
use rusqlite::{params_from_iter, types::Value as Sql, OptionalExtension};
use serde::Serialize;

/// Severity names indexed by `sev_rank` (Severity as i64).
pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

fn sev_name(rank: Option<i64>) -> Option<&'static str> {
    rank.and_then(|r| SEVERITIES.get(r as usize).copied())
}

pub fn sev_rank(name: &str) -> Option<i64> {
    SEVERITIES.iter().position(|s| *s == name).map(|p| p as i64)
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub since: TsMs,
    pub events: i64,
    /// findings in range by severity name
    pub findings: std::collections::BTreeMap<&'static str, i64>,
    pub open_alerts: i64,
    pub actors: i64,
    pub first_event: Option<TsMs>,
    pub last_event: Option<TsMs>,
}

#[derive(Debug, Serialize)]
pub struct Bucket {
    pub t: TsMs,
    pub events: i64,
    pub info: i64,
    pub low: i64,
    pub medium: i64,
    pub high: i64,
    pub critical: i64,
}

#[derive(Debug, Serialize)]
pub struct AlertOut {
    pub id: i64,
    pub actor_key: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub first_ts: TsMs,
    pub last_ts: TsMs,
    pub count: i64,
    /// Detail of the most recent finding (what happened, in one line).
    pub last_detail: Option<String>,
    pub last_confidence: Option<String>,
    /// An event behind the most recent finding, for "show evidence".
    pub last_event_id: Option<i64>,
    /// Sequence evidence of the most recent finding (empty array if none).
    pub last_steps: serde_json::Value,
    /// While muted: when the mute ends (None = no end date).
    pub muted_until: Option<TsMs>,
}

/// One row of the append-only dismiss/mute history.
#[derive(Debug, Serialize)]
pub struct AuditOut {
    pub ts: TsMs,
    pub alert_id: i64,
    pub actor_key: String,
    pub rule_id: String,
    pub title: String,
    pub action: String,
    pub muted_until: Option<TsMs>,
    pub client: String,
}

fn parse_steps(s: Option<String>) -> serde_json::Value {
    s.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!([]))
}

const ALERT_COLS: &str =
    "a.id, a.actor_key, a.rule_id, a.title, a.severity, a.status, a.first_ts, a.last_ts, a.count,
    (SELECT f.detail FROM findings f WHERE f.alert_id = a.id ORDER BY f.ts DESC LIMIT 1),
    (SELECT f.confidence FROM findings f WHERE f.alert_id = a.id ORDER BY f.ts DESC LIMIT 1),
    (SELECT fe.event_id FROM findings f JOIN finding_events fe ON fe.finding_id = f.id
       WHERE f.alert_id = a.id ORDER BY f.ts DESC LIMIT 1),
    (SELECT f.steps FROM findings f WHERE f.alert_id = a.id ORDER BY f.ts DESC LIMIT 1),
    a.muted_until";

fn alert_row(r: &rusqlite::Row) -> rusqlite::Result<AlertOut> {
    Ok(AlertOut {
        id: r.get(0)?,
        actor_key: r.get(1)?,
        rule_id: r.get(2)?,
        title: r.get(3)?,
        severity: r.get(4)?,
        status: r.get(5)?,
        first_ts: r.get(6)?,
        last_ts: r.get(7)?,
        count: r.get(8)?,
        last_detail: r.get(9)?,
        last_confidence: r.get(10)?,
        last_event_id: r.get(11)?,
        last_steps: parse_steps(r.get(12)?),
        muted_until: r.get(13)?,
    })
}

#[derive(Debug, Serialize)]
pub struct FindingOut {
    pub id: i64,
    pub ts: TsMs,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub actor_key: String,
    pub confidence: String,
    pub detail: String,
    pub tags: serde_json::Value,
    pub alert_id: Option<i64>,
    pub event_ids: Vec<i64>,
    /// Sequence evidence (stored events with attribution), if any.
    pub steps: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct EventOut {
    pub id: i64,
    pub ts: TsMs,
    pub kind: String,
    pub source: String,
    pub pid: i64,
    pub exe: Option<String>,
    pub actor_key: Option<String>,
    pub confidence: Option<String>,
    /// Highest linked finding severity, if any.
    pub severity: Option<&'static str>,
    pub rules: Vec<String>,
    /// The stored (redacted) `lk_schema::Event`.
    pub event: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct ActorOut {
    pub key: String,
    pub kind: String,
    pub first_seen: TsMs,
    pub last_seen: TsMs,
    pub risk: f64,
    pub findings: i64,
    pub max_severity: Option<&'static str>,
}

/// Low-importance findings grouped by rule (the dashboard's "other things noticed").
#[derive(Debug, Serialize)]
pub struct NoteOut {
    pub rule_id: String,
    pub title: String,
    pub severity: &'static str,
    pub count: i64,
    pub actors: Vec<String>,
    pub last_ts: TsMs,
}

#[derive(Debug, Default, Clone)]
pub struct EventFilter {
    pub since: TsMs,
    pub min_severity: Option<i64>,
    pub kind: Option<String>,
    pub actor: Option<String>,
    /// Substring match on the event JSON.
    pub text: Option<String>,
    /// Page backwards: only ids below this.
    pub before_id: Option<i64>,
    pub limit: i64,
}

impl Store {
    pub fn summary(&self, since: TsMs) -> Result<Summary> {
        let c = &self.conn;
        let mut findings: std::collections::BTreeMap<&'static str, i64> =
            SEVERITIES.iter().map(|s| (*s, 0)).collect();
        let mut st =
            c.prepare("SELECT sev_rank, count(*) FROM findings WHERE ts >= ?1 GROUP BY sev_rank")?;
        for row in st.query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (rank, n) = row?;
            if let Some(name) = sev_name(Some(rank)) {
                findings.insert(name, n);
            }
        }
        let (first_event, last_event) =
            c.query_row("SELECT min(ts), max(ts) FROM events", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        Ok(Summary {
            since,
            events: c.query_row("SELECT count(*) FROM events WHERE ts >= ?1", [since], |r| {
                r.get(0)
            })?,
            findings,
            open_alerts: c.query_row(
                "SELECT count(*) FROM alerts WHERE status = 'open' AND last_ts >= ?1",
                [since],
                |r| r.get(0),
            )?,
            actors: c.query_row(
                "SELECT count(*) FROM actors WHERE last_seen >= ?1",
                [since],
                |r| r.get(0),
            )?,
            first_event,
            last_event,
        })
    }

    /// `n` equal buckets from `since` to `until`: stored events and findings by severity.
    pub fn timeline(&self, since: TsMs, until: TsMs, n: i64) -> Result<Vec<Bucket>> {
        let n = n.clamp(1, 500);
        let width = ((until - since) / n).max(1);
        let mut out: Vec<Bucket> = (0..n)
            .map(|i| Bucket {
                t: since + i * width,
                events: 0,
                info: 0,
                low: 0,
                medium: 0,
                high: 0,
                critical: 0,
            })
            .collect();
        let idx = |ts: i64| (((ts - since) / width).clamp(0, n - 1)) as usize;
        let mut st = self.conn.prepare(
            "SELECT (ts - ?1) / ?2, count(*) FROM events WHERE ts >= ?1 AND ts < ?3 GROUP BY 1",
        )?;
        for row in st.query_map([since, width, until], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (b, c) = row?;
            out[idx(since + b * width)].events += c;
        }
        let mut st = self.conn.prepare(
            "SELECT (ts - ?1) / ?2, sev_rank, count(*) FROM findings WHERE ts >= ?1 AND ts < ?3 GROUP BY 1, 2",
        )?;
        for row in st.query_map([since, width, until], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (b, rank, c) = row?;
            let bucket = &mut out[idx(since + b * width)];
            match rank {
                0 => bucket.info += c,
                1 => bucket.low += c,
                2 => bucket.medium += c,
                3 => bucket.high += c,
                _ => bucket.critical += c,
            }
        }
        Ok(out)
    }

    /// Most recent dismiss/mute/unmute changes, newest first.
    pub fn audit(&self, limit: i64) -> Result<Vec<AuditOut>> {
        let mut st = self.conn.prepare(
            "SELECT ts, alert_id, actor_key, rule_id, title, action, muted_until, client
             FROM alert_audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit], |r| {
            Ok(AuditOut {
                ts: r.get(0)?,
                alert_id: r.get(1)?,
                actor_key: r.get(2)?,
                rule_id: r.get(3)?,
                title: r.get(4)?,
                action: r.get(5)?,
                muted_until: r.get(6)?,
                client: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Alerts touched since `since`, worst and most recent first.
    pub fn alerts_since(&self, since: TsMs, limit: i64) -> Result<Vec<AlertOut>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {ALERT_COLS} FROM alerts a WHERE a.last_ts >= ?1
             ORDER BY (a.status = 'open') DESC, a.sev_rank DESC, a.last_ts DESC LIMIT ?2"
        ))?;
        let rows = st.query_map([since, limit], alert_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn findings_where(&self, clause: &str, arg: i64, limit: i64) -> Result<Vec<FindingOut>> {
        let sql = format!(
            "SELECT f.id, f.ts, f.rule_id, f.title, f.severity, f.actor_key, f.confidence, f.detail, f.tags, f.alert_id,
                    (SELECT group_concat(event_id) FROM finding_events WHERE finding_id = f.id), f.steps
             FROM findings f WHERE {clause} ORDER BY f.ts DESC LIMIT ?2"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map([arg, limit], |r| {
            let tags: String = r.get(8)?;
            let ids: Option<String> = r.get(10)?;
            Ok(FindingOut {
                id: r.get(0)?,
                ts: r.get(1)?,
                rule_id: r.get(2)?,
                title: r.get(3)?,
                severity: r.get(4)?,
                actor_key: r.get(5)?,
                confidence: r.get(6)?,
                detail: r.get(7)?,
                tags: serde_json::from_str(&tags).unwrap_or_default(),
                alert_id: r.get(9)?,
                event_ids: ids
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(|x| x.parse().ok())
                    .collect(),
                steps: parse_steps(r.get(11)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn alert(&self, id: i64) -> Result<Option<(AlertOut, Vec<FindingOut>)>> {
        let a = self
            .conn
            .query_row(
                &format!("SELECT {ALERT_COLS} FROM alerts a WHERE a.id = ?1"),
                [id],
                alert_row,
            )
            .optional()?;
        match a {
            Some(a) => Ok(Some((a, self.findings_where("f.alert_id = ?1", id, 200)?))),
            None => Ok(None),
        }
    }

    pub fn findings_for_event(&self, event_id: i64) -> Result<Vec<FindingOut>> {
        self.findings_where(
            "f.id IN (SELECT finding_id FROM finding_events WHERE event_id = ?1)",
            event_id,
            50,
        )
    }

    fn event_row(r: &rusqlite::Row) -> rusqlite::Result<EventOut> {
        let json: String = r.get(8)?;
        let rules: Option<String> = r.get(10)?;
        Ok(EventOut {
            id: r.get(0)?,
            ts: r.get(1)?,
            kind: r.get(2)?,
            source: r.get(3)?,
            pid: r.get(4)?,
            exe: r.get(5)?,
            actor_key: r.get(6)?,
            confidence: r.get(7)?,
            event: serde_json::from_str(&json).unwrap_or(serde_json::Value::Null),
            severity: sev_name(r.get(9)?),
            rules: rules
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }

    pub fn events(&self, f: &EventFilter) -> Result<Vec<EventOut>> {
        let mut wh = vec!["e.ts >= ?".to_owned()];
        let mut args: Vec<Sql> = vec![Sql::Integer(f.since)];
        if let Some(k) = &f.kind {
            wh.push("e.kind = ?".into());
            args.push(Sql::Text(k.clone()));
        }
        if let Some(a) = &f.actor {
            wh.push("e.actor_key = ?".into());
            args.push(Sql::Text(a.clone()));
        }
        if let Some(t) = &f.text {
            wh.push("e.json LIKE ? ESCAPE '\\'".into());
            let esc = t
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            args.push(Sql::Text(format!("%{esc}%")));
        }
        if let Some(b) = f.before_id {
            wh.push("e.id < ?".into());
            args.push(Sql::Integer(b));
        }
        // With a severity floor, drive the query from findings (small) rather
        // than scanning every event in range.
        if let Some(min) = f.min_severity {
            wh.push(
                "e.id IN (SELECT fe.event_id FROM finding_events fe JOIN findings f2 ON f2.id = fe.finding_id WHERE f2.sev_rank >= ?)"
                    .into(),
            );
            args.push(Sql::Integer(min));
        }
        args.push(Sql::Integer(f.limit.clamp(1, 1000)));
        let sql = format!(
            "SELECT e.id, e.ts, e.kind, e.source, e.pid, e.exe, e.actor_key, e.confidence, e.json,
                    (SELECT max(f.sev_rank) FROM finding_events fe JOIN findings f ON f.id = fe.finding_id WHERE fe.event_id = e.id),
                    (SELECT group_concat(DISTINCT f.rule_id) FROM finding_events fe JOIN findings f ON f.id = fe.finding_id WHERE fe.event_id = e.id)
             FROM events e WHERE {} ORDER BY e.id DESC LIMIT ?",
            wh.join(" AND ")
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(params_from_iter(args), Self::event_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn event(&self, id: i64) -> Result<Option<EventOut>> {
        let f = EventFilter {
            since: i64::MIN,
            before_id: Some(id + 1),
            limit: 1,
            ..Default::default()
        };
        Ok(self.events(&f)?.into_iter().find(|e| e.id == id))
    }

    pub fn actors(&self, since: TsMs, limit: i64) -> Result<Vec<ActorOut>> {
        let mut st = self.conn.prepare(
            "SELECT a.key, a.kind, a.first_seen, a.last_seen, a.risk,
                    (SELECT count(*) FROM findings f WHERE f.actor_key = a.key AND f.ts >= ?1 AND f.sev_rank > 0),
                    (SELECT max(sev_rank) FROM findings f WHERE f.actor_key = a.key AND f.ts >= ?1)
             FROM actors a WHERE a.last_seen >= ?1
             ORDER BY a.risk DESC, a.last_seen DESC LIMIT ?2",
        )?;
        let rows = st.query_map([since, limit], |r| {
            Ok(ActorOut {
                key: r.get(0)?,
                kind: r.get(1)?,
                first_seen: r.get(2)?,
                last_seen: r.get(3)?,
                risk: r.get(4)?,
                findings: r.get(5)?,
                max_severity: sev_name(r.get(6)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// FYI (low) and learning (info) findings since `since`, grouped by rule.
    pub fn notes(&self, since: TsMs) -> Result<Vec<NoteOut>> {
        let mut st = self.conn.prepare(
            "SELECT rule_id, max(title), max(sev_rank), count(*), group_concat(DISTINCT actor_key), max(ts)
             FROM findings WHERE ts >= ?1 AND sev_rank <= 1 GROUP BY rule_id ORDER BY max(sev_rank) DESC, count(*) DESC",
        )?;
        let rows = st.query_map([since], |r| {
            let actors: Option<String> = r.get(4)?;
            Ok(NoteOut {
                rule_id: r.get(0)?,
                title: r.get(1)?,
                severity: sev_name(r.get(2)?).unwrap_or("info"),
                count: r.get(3)?,
                actors: actors
                    .unwrap_or_default()
                    .split(',')
                    .map(str::to_owned)
                    .collect(),
                last_ts: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Distinct event kinds stored since `since` (for the filter dropdown).
    pub fn kinds(&self, since: TsMs) -> Result<Vec<(String, i64)>> {
        let mut st = self.conn.prepare(
            "SELECT kind, count(*) FROM events WHERE ts >= ?1 GROUP BY kind ORDER BY 2 DESC",
        )?;
        let rows = st.query_map([since], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;
    use lk_schema::*;

    fn ev(ts: TsMs, path: &str) -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts,
            source: Source::Replay,
            process: ProcessRef {
                pid: 1,
                exe: Some("/bin/cat".into()),
                ..Default::default()
            },
            kind: EventKind::FileOpen {
                path: path.into(),
                access: FileAccess::Read,
            },
            attribution: Some(Attribution {
                actor: Actor::AiAgent {
                    name: "claude-code".into(),
                },
                confidence: Confidence::High,
                chain: vec![],
            }),
        }
    }

    fn finding(ts: TsMs, sev: Severity) -> Finding {
        Finding {
            rule_id: format!("R-{sev:?}"),
            title: "t".into(),
            severity: sev,
            ts,
            actor: Actor::AiAgent {
                name: "claude-code".into(),
            },
            confidence: Confidence::High,
            detail: "d".into(),
            tags: vec![],
            event_ids: vec![],
            steps: vec![],
        }
    }

    #[test]
    fn dashboard_queries() {
        let mut s = Store::open_in_memory().unwrap();
        let quiet = s.insert_event(&ev(1_000, "/a")).unwrap();
        let hot = s.insert_event(&ev(2_000, "/Users/x/.ssh/id_rsa")).unwrap();
        s.record_finding(&finding(2_000, Severity::High), Some(hot))
            .unwrap();
        s.record_finding(&finding(2_000, Severity::Info), Some(hot))
            .unwrap();
        s.upsert_actor(
            &Actor::AiAgent {
                name: "claude-code".into(),
            },
            2_000,
            20.0,
        )
        .unwrap();

        let sum = s.summary(0).unwrap();
        assert_eq!(
            (
                sum.events,
                sum.findings["high"],
                sum.findings["info"],
                sum.open_alerts
            ),
            (2, 1, 1, 1)
        );

        let tl = s.timeline(0, 4_000, 4).unwrap();
        assert_eq!(tl.iter().map(|b| b.events).sum::<i64>(), 2);
        assert_eq!(tl[2].high, 1);

        let all = s
            .events(&super::EventFilter {
                since: 0,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, hot, "newest first");
        assert_eq!(
            all[0].severity,
            Some("high"),
            "criticality = worst linked finding"
        );
        assert_eq!(all[1].severity, None);
        let hi = s
            .events(&super::EventFilter {
                since: 0,
                limit: 10,
                min_severity: Some(3),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(hi.iter().map(|e| e.id).collect::<Vec<_>>(), [hot]);
        let txt = s
            .events(&super::EventFilter {
                since: 0,
                limit: 10,
                text: Some("id_rsa".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(txt.len(), 1);
        assert_eq!(s.event(quiet).unwrap().unwrap().id, quiet);

        let alerts = s.alerts_since(0, 10).unwrap();
        assert_eq!(alerts.len(), 1);
        let (_, fs) = s.alert(alerts[0].id).unwrap().unwrap();
        assert_eq!(fs[0].event_ids, [hot]);
        assert_eq!(s.findings_for_event(hot).unwrap().len(), 2);

        let actors = s.actors(0, 10).unwrap();
        assert_eq!(
            (actors[0].findings, actors[0].max_severity),
            (1, Some("high"))
        );
        assert_eq!(s.kinds(0).unwrap(), [("file_open".to_owned(), 2)]);
        let notes = s.notes(0).unwrap();
        assert_eq!(
            (notes.len(), notes[0].count, notes[0].severity),
            (1, 1, "info")
        );
        assert_eq!(notes[0].actors, ["agent:claude-code"]);
    }
}
