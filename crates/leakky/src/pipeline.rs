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
    /// Events not stored because of `Pipeline::saving_space`.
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
    /// Disk is nearly full (or the DB too big): store only events that
    /// explain a finding, so findings keep working as long as possible.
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
        // Per-process byte deltas arrive every poll; keep them in memory for
        // the correlator but only store the ones that explain a finding.
        let skip_store = p.findings.is_empty()
            && (matches!(p.event.kind, EventKind::NetBytes { .. })
                || (self.saving_space
                    && !matches!(
                        p.event.kind,
                        EventKind::SensorHealth { .. } | EventKind::InventoryChanged { .. }
                    )));
        if skip_store {
            if self.saving_space && !matches!(p.event.kind, EventKind::NetBytes { .. }) {
                self.stats.not_stored += 1;
            }
            return Ok(Handled {
                findings: vec![],
                attribution: p.event.attribution,
            });
        }
        let event_id = self.store.insert_event(&p.event)?;
        if let EventKind::InventoryChanged { item, change } = &p.event.kind {
            self.store.record_inventory(item, *change, p.event.ts)?;
        }
        if let Some(a) = &p.event.attribution {
            let risk = self.engine.scores.get(&a.actor.key(), p.event.ts);
            self.store.upsert_actor(&a.actor, p.event.ts, risk)?;
        }
        if let EventKind::NetConnection {
            remote,
            remote_host,
            ..
        } = &p.event.kind
        {
            self.store
                .upsert_endpoint(remote, remote_host.as_deref(), p.event.ts)?;
        }
        let mut out = vec![];
        for f in p.findings {
            *self.stats.findings.entry(f.severity).or_default() += 1;
            let rec = self.store.record_finding(&f, Some(event_id))?;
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
