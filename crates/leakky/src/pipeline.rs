//! Engine + store wiring shared by `run` and `replay`.

use anyhow::Result;
use lk_engine::Engine;
use lk_schema::{Actor, Attribution, Event, EventKind, Finding, Severity};
use lk_store::{Recorded, Store};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct Stats {
    pub events: u64,
    pub kept: u64,
    pub dropped: u64,
    /// Events checked but not written to disk (nothing flagged them).
    pub not_stored: u64,
    pub findings: BTreeMap<Severity, u64>,
    /// Every event seen, by kind (before the pre-filter).
    pub by_kind: BTreeMap<&'static str, u64>,
}

/// What one event produced.
#[derive(Debug, Default)]
pub struct Handled {
    pub findings: Vec<(Finding, Recorded)>,
    pub attribution: Option<Attribution>,
}

pub struct Pipeline {
    pub engine: Engine,
    pub store: Store,
    pub stats: Stats,
    /// Disk is nearly full (or the DB near its cap): store evidence only for
    /// findings at Review level and up.
    pub saving_space: bool,
}

impl Pipeline {
    pub fn new(engine: Engine, store: Store) -> Self {
        Self {
            engine,
            store,
            stats: Stats::default(),
            saving_space: false,
        }
    }

    /// Process one event end to end.
    pub fn handle(&mut self, ev: Event) -> Result<Handled> {
        self.stats.events += 1;
        *self
            .stats
            .by_kind
            .entry(lk_engine::kind_name(&ev.kind))
            .or_default() += 1;
        let p = self.engine.process(ev);
        if !p.keep {
            self.stats.dropped += 1;
            return Ok(Handled::default());
        }
        self.stats.kept += 1;
        // Only flagged activity is written to disk: events behind a finding
        // above "learning" level (in saving-space mode, Review and up), plus
        // sensor-health changes, which show when Leakky was partly blind.
        // Everything else is checked live and then forgotten.
        let floor = if self.saving_space {
            Severity::Medium
        } else {
            Severity::Low
        };
        let store_event = matches!(p.event.kind, EventKind::SensorHealth { .. })
            || p.findings.iter().any(|f| f.severity >= floor);
        if let EventKind::InventoryChanged { item, change } = &p.event.kind {
            self.store.record_inventory(item, *change, p.event.ts)?;
        }
        let event_id = if store_event {
            let id = self.store.insert_event(&p.event)?;
            if let EventKind::NetConnection {
                remote,
                remote_host,
                ..
            } = &p.event.kind
            {
                self.store
                    .upsert_endpoint(remote, remote_host.as_deref(), p.event.ts)?;
            }
            Some(id)
        } else {
            if !matches!(p.event.kind, EventKind::NetBytes { .. }) {
                self.stats.not_stored += 1;
            }
            None
        };
        let mut out = vec![];
        for f in p.findings {
            *self.stats.findings.entry(f.severity).or_default() += 1;
            let rec = self.store.record_finding(&f, event_id)?;
            let risk = self.engine.scores.get(&f.actor.key(), f.ts);
            self.store.upsert_actor(&f.actor, f.ts, risk)?;
            out.push((f, rec));
        }
        Ok(Handled {
            findings: out,
            attribution: p.event.attribution,
        })
    }

    pub fn save_baselines(&mut self, now: i64) -> Result<usize> {
        for key in std::mem::take(&mut self.engine.baselines.evicted) {
            self.store.delete_baseline(&key)?;
        }
        let mut n = 0;
        for (key, b) in self.engine.baselines.export() {
            self.store
                .save_baseline(key, &serde_json::to_string(b)?, now)?;
            n += 1;
        }
        Ok(n)
    }

    pub fn load_baselines(&mut self) -> Result<usize> {
        let rows = self.store.load_baselines()?;
        let n = rows.len();
        for (key, json) in rows {
            match serde_json::from_str(&json) {
                Ok(b) => self.engine.baselines.import(key, b),
                Err(e) => tracing::warn!(%key, error = %e, "skipping unreadable baseline"),
            }
        }
        Ok(n)
    }
}

/// Short label for an actor in a chain: `cat`, `agent:claude-code`, `app:iTerm.app`.
pub fn short(a: &Actor) -> String {
    match a {
        Actor::Binary { exe, .. } => exe.rsplit('/').next().unwrap_or(exe).to_owned(),
        Actor::App { bundle_id, .. } => {
            format!("app:{}", bundle_id.rsplit('/').next().unwrap_or(bundle_id))
        }
        other => other.key(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lk_engine::EngineConfig;
    use lk_store::{AlertStatus, StatusChange};

    /// The whole path of a decoy alert: stored once, notified without naming
    /// the file, quiet once the user says it's normal for that program.
    #[test]
    fn decoy_alerts_are_notified_without_the_file_and_can_be_muted() {
        let cfg = crate::config::load(None).unwrap();
        let titles = crate::ui::explanations(&cfg.rules);
        let resolver = cfg.resolver().unwrap();
        let mut pl = Pipeline::new(
            Engine::new(EngineConfig::default(), cfg.rules, resolver),
            Store::open_in_memory().unwrap(),
        );
        let path = "/Users/dev/.aws/credentials-2019";
        pl.engine.set_decoys([path], None);
        let open = |ts: i64, exe: &str| -> Event {
            serde_json::from_value(serde_json::json!({
                "v": 1, "ts": ts, "source": "replay",
                "process": {"pid": 9, "ppid": 1, "exe": exe},
                "kind": {"type": "file_open", "path": path, "access": "read"},
            }))
            .unwrap()
        };
        let mut notifier = crate::notify::Notifier::new(Some(Severity::Critical));

        let h = pl.handle(open(1, "/opt/backup/bin/backup")).unwrap();
        assert_eq!(h.findings.len(), 1, "one event, one alert");
        let (f, rec) = &h.findings[0];
        let note = notifier
            .on_finding(f, rec, Some(path), &titles, 1, true)
            .unwrap();
        assert_eq!(note.subtitle, "A program opened one of your decoys");
        for text in [&note.title, &note.subtitle, &note.body, &f.detail] {
            assert!(
                !text.contains("credentials-2019") && !text.contains(".aws"),
                "{text}"
            );
        }
        // the dashboard can still say which file it was
        let shown = pl.store.event(f_event(&pl, rec)).unwrap().unwrap();
        assert!(shown.event.to_string().contains(path));

        let muted = StatusChange {
            status: AlertStatus::Muted,
            muted_until: None,
            now: 2,
            client: "test",
        };
        pl.store
            .set_alert_status(rec.alert_id.unwrap(), muted)
            .unwrap();
        let h = pl.handle(open(3, "/opt/backup/bin/backup")).unwrap();
        let (f, rec) = &h.findings[0];
        assert!(rec.muted);
        assert!(notifier
            .on_finding(f, rec, Some(path), &titles, 3, true)
            .is_none());
        // muted for that program only
        let h = pl.handle(open(4, "/opt/other/bin/other")).unwrap();
        assert!(h.findings[0].1.new_alert && !h.findings[0].1.muted);
    }

    fn f_event(pl: &Pipeline, rec: &Recorded) -> i64 {
        let (_, findings) = pl.store.alert(rec.alert_id.unwrap()).unwrap().unwrap();
        findings[0].event_ids[0]
    }
}
