//! Is each sensor actually working? (ARCHITECTURE §4, "Sensor health".)
//!
//! A monitor that has silently stopped looking is worse than none: the
//! dashboard would keep saying "nothing needs attention". Sensors send
//! `SensorHealth` heartbeats; this tracks them and turns silence, crashes
//! and self-reported problems into a status the dashboard shows as a
//! "Leakky is partly blind" banner.

use lk_schema::{Source, TsMs};
use serde_json::{json, Value};

/// Startup grace before a sensor that hasn't reported counts as silent.
const GRACE_MS: i64 = 90_000;

pub struct SensorState {
    pub name: &'static str,
    /// What it watches, for the banner ("file and process activity").
    pub covers: &'static str,
    /// Heartbeat interval; silence for 3× this (+30 s) means it's stuck.
    pub every_ms: i64,
    pub status: String,
    pub detail: Option<String>,
    pub last_seen: Option<TsMs>,
    /// When `status` last changed.
    pub since: TsMs,
    /// The sensor task ended (crashed or gave up).
    pub ended: Option<String>,
}

pub struct Health {
    pub started: TsMs,
    pub sensors: Vec<SensorState>,
    /// Problems that aren't sensors (storage): name → (covers, status, detail, since).
    pub conditions: Vec<(&'static str, &'static str, String, String, TsMs)>,
}

fn label(src: Source) -> &'static str {
    match src {
        Source::Es => "es",
        Source::Kernel => "kernel",
        Source::NetPoll => "net",
        Source::Persist => "persist",
        Source::Inventory => "inventory",
        Source::Names => "names",
        Source::EsNative => "es-native",
        Source::Ne => "ne",
        Source::Replay => "replay",
    }
}

impl Health {
    pub fn new(now: TsMs) -> Self {
        let s = |name, covers, every_s: i64| SensorState {
            name,
            covers,
            every_ms: every_s * 1000,
            status: "starting".into(),
            detail: None,
            last_seen: None,
            since: now,
            ended: None,
        };
        let hb = lk_sensors::HEARTBEAT.as_secs() as i64;
        let files = if cfg!(target_os = "linux") {
            "kernel"
        } else {
            "es"
        };
        let mut me = Self {
            started: now,
            conditions: vec![],
            sensors: vec![
                s(
                    files,
                    "Which files programs open and which programs they start",
                    hb,
                ),
                s(
                    "net",
                    "Which programs connect to the internet, and how much they send",
                    hb,
                ),
                s(
                    "persist",
                    "Programs set to start automatically, and app permissions",
                    hb,
                ),
                s(
                    "inventory",
                    "Add-ons installed in your code editors and AI tools",
                    300,
                ),
                s("names", "Website names for network connections", hb),
            ],
        };
        // Say what isn't watched, rather than look as if all is well.
        if cfg!(target_os = "linux") {
            me.sensors
                .retain(|s| matches!(s.name, "kernel" | "inventory"));
            for (name, covers) in [
                (
                    "net",
                    "Which programs connect to the internet, and how much they send",
                ),
                ("persist", "Changes made while Leakky wasn't running"),
            ] {
                let why = "not built for Linux yet".to_owned();
                me.condition(name, covers, Some(("missing", why)), now);
            }
        }
        me
    }

    fn get(&mut self, name: &str) -> Option<&mut SensorState> {
        self.sensors.iter_mut().find(|s| s.name == name)
    }

    /// Record a heartbeat. Returns true when the status changed (worth
    /// logging and storing; repeated `ok`s aren't).
    pub fn report(&mut self, src: Source, status: &str, detail: Option<&str>, now: TsMs) -> bool {
        let Some(s) = self.get(label(src)) else {
            return false;
        };
        let before = s.status.clone();
        s.last_seen = Some(now);
        s.detail = detail.map(str::to_owned);
        if s.status != status {
            s.status = status.to_owned();
            s.since = now;
        }
        // "starting" → "ok" is the normal start, not news.
        before != status && !(before == "starting" && status == "ok")
    }

    /// Set or clear (`None`) a non-sensor problem. Returns true if it changed.
    pub fn condition(
        &mut self,
        name: &'static str,
        covers: &'static str,
        problem: Option<(&str, String)>,
        now: TsMs,
    ) -> bool {
        let pos = self.conditions.iter().position(|c| c.0 == name);
        match (pos, problem) {
            (None, None) => false,
            (Some(i), None) => {
                self.conditions.remove(i);
                true
            }
            (Some(i), Some((status, detail))) => {
                let c = &mut self.conditions[i];
                let changed = c.2 != status;
                if changed {
                    c.4 = now;
                }
                c.2 = status.to_owned();
                c.3 = detail;
                changed
            }
            (None, Some((status, detail))) => {
                self.conditions
                    .push((name, covers, status.to_owned(), detail, now));
                true
            }
        }
    }

    pub fn task_ended(&mut self, name: &str, why: String, now: TsMs) {
        if let Some(s) = self.get(name) {
            if s.ended.is_none() {
                s.ended = Some(why);
                s.since = now;
            }
        }
    }

    /// Effective status: what the sensor said, unless it has gone quiet or
    /// its task is gone.
    fn effective(&self, s: &SensorState, now: TsMs) -> (String, Option<String>) {
        if let Some(why) = &s.ended {
            return ("down".into(), Some(why.clone()));
        }
        let quiet_after = 3 * s.every_ms + 30_000;
        match s.last_seen {
            None if now - self.started > GRACE_MS.max(quiet_after) => (
                "silent".into(),
                Some("hasn't reported since Leakky started".into()),
            ),
            Some(t) if now - t > quiet_after => (
                "silent".into(),
                Some(format!("no report for {} s", (now - t) / 1000)),
            ),
            _ => (s.status.clone(), s.detail.clone()),
        }
    }

    /// Sensors that are not fully working right now, for logging.
    pub fn problems(&self, now: TsMs) -> Vec<(&'static str, String, Option<String>)> {
        self.sensors
            .iter()
            .filter_map(|s| {
                let (st, d) = self.effective(s, now);
                (!matches!(st.as_str(), "ok" | "starting")).then_some((s.name, st, d))
            })
            .chain(
                self.conditions
                    .iter()
                    .map(|c| (c.0, c.2.clone(), Some(c.3.clone()))),
            )
            .collect()
    }

    pub fn to_json(&self, now: TsMs) -> Value {
        let list: Vec<Value> = self
            .sensors
            .iter()
            .map(|s| {
                let (status, detail) = self.effective(s, now);
                json!({
                    "name": s.name,
                    "covers": s.covers,
                    "status": status,
                    "ok": matches!(status.as_str(), "ok" | "starting"),
                    "detail": detail,
                    "last_seen": s.last_seen,
                    "since": s.since,
                })
            })
            .chain(self.conditions.iter().map(|c| {
                json!({
                    "name": c.0,
                    "covers": c.1,
                    "status": c.2,
                    "ok": false,
                    "detail": c.3,
                    "last_seen": now,
                    "since": c.4,
                })
            }))
            .collect();
        json!(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_and_crashes_are_problems() {
        let mut h = Health::new(0);
        let (files, src) = if cfg!(target_os = "linux") {
            ("kernel", Source::Kernel)
        } else {
            ("es", Source::Es)
        };
        // On Linux some sensors don't exist yet, which is said from the start.
        let missing: Vec<_> = h.conditions.drain(..).map(|c| c.0).collect();
        assert_eq!(missing.contains(&"net"), cfg!(target_os = "linux"));
        assert!(h.problems(10_000).is_empty(), "grace period");
        // one reports, the others never do
        assert!(!h.report(src, "ok", Some("1000 records"), 10_000));
        let p = h.problems(125_000);
        let names: Vec<_> = p.iter().map(|x| x.0).collect();
        assert!(!names.contains(&"inventory"), "it reports every 5 min");
        assert!(h.problems(1_000_000).iter().any(|x| x.0 == "inventory"));
        assert!(names.contains(&"net") != missing.contains(&"net"));
        assert!(!names.contains(&files), "it reported recently");
        // it goes quiet
        let p = h.problems(10_000 + 3 * 30_000 + 30_001);
        assert!(p.iter().any(|x| x.0 == files && x.1 == "silent"), "{p:?}");
        // self-reported degraded, then recovery
        assert!(h.report(src, "degraded", Some("format changed"), 200_000));
        assert!(h
            .problems(200_001)
            .iter()
            .any(|x| x.0 == files && x.1 == "degraded"));
        assert!(h.report(src, "ok", None, 210_000));
        // task death wins
        h.task_ended(files, "eslogger can't start".into(), 220_000);
        let j = h.to_json(220_001);
        let es = &j.as_array().unwrap()[0];
        assert_eq!(
            (es["status"].as_str(), es["ok"].as_bool()),
            (Some("down"), Some(false))
        );
    }
}
