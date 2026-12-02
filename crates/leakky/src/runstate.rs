//! Evidence of Leakky not running (ARCHITECTURE §9, self-integrity).
//!
//! Something with admin rights can always stop a root process; it can't
//! stop the next start from noticing. `run-state.json` (root-only data dir)
//! records when the daemon started, that it was still alive (every minute)
//! and how it stopped. At start-up the previous record turns into a finding:
//!
//! - LK-SELF-002 (medium): no clean stop recorded: crashed, power loss, or
//!   killed with SIGKILL (which can't be caught).
//! - LK-SELF-003 (low): stopped normally (Ctrl-C / SIGTERM: launchctl,
//!   shutdown, or `kill`), with how long monitoring was off.

use lk_schema::{Actor, Confidence, Finding, Severity, TsMs};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunState {
    pub pid: u32,
    pub started_at: TsMs,
    pub alive_at: TsMs,
    /// Set on a clean stop: (when, how).
    pub stopped: Option<(TsMs, String)>,
    /// Last daily clean-up (kept across restarts).
    #[serde(default)]
    pub last_cleanup: Option<TsMs>,
}

pub struct Tracker {
    path: PathBuf,
    pub state: RunState,
}

impl Tracker {
    /// Read the previous run's record and start a new one. Returns the
    /// finding describing the gap, if there was a previous run.
    pub fn start(data_dir: &Path, now: TsMs) -> (Self, Option<Finding>) {
        let path = data_dir.join("run-state.json");
        let prev: Option<RunState> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let t = Self {
            path,
            state: RunState {
                pid: std::process::id(),
                started_at: now,
                alive_at: now,
                stopped: None,
                last_cleanup: prev.as_ref().and_then(|p| p.last_cleanup),
            },
        };
        t.save();
        (t, prev.map(|p| gap_finding(&p, now)))
    }

    pub fn cleaned(&mut self, now: TsMs) {
        self.state.last_cleanup = Some(now);
        self.save();
    }

    pub fn alive(&mut self, now: TsMs) {
        self.state.alive_at = now;
        self.save();
    }

    pub fn stopped(&mut self, now: TsMs, how: &str) {
        self.state.alive_at = now;
        self.state.stopped = Some((now, how.to_owned()));
        self.save();
    }

    fn save(&self) {
        if let Ok(b) = serde_json::to_vec(&self.state) {
            if let Err(e) = lk_sensors::write_private(&self.path, &b) {
                tracing::warn!(error = %e, "saving run state");
            }
        }
    }
}

/// Local time via date(1) (no time-zone database in the binary).
fn when(ts: TsMs) -> String {
    let secs = (ts / 1000).to_string();
    std::process::Command::new("/bin/date")
        .args(["-r", &secs, "+%Y-%m-%d %H:%M"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{secs} (unix time)"))
}

fn span(ms: i64) -> String {
    let m = ms.max(0) / 60_000;
    match m {
        0 => "less than a minute".into(),
        1..=89 => format!("about {m} min"),
        90..=2879 => format!("about {:.1} hours", m as f64 / 60.0),
        _ => format!("about {} days", m / 1440),
    }
}

fn gap_finding(prev: &RunState, now: TsMs) -> Finding {
    let actor = Actor::Binary {
        exe: std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "leakky".into()),
        signing_id: None,
    };
    let (rule_id, title, severity, detail) = match &prev.stopped {
        None => (
            "LK-SELF-002",
            "Leakky stopped unexpectedly",
            Severity::Medium,
            format!(
                "The previous Leakky (pid {}) was last seen running at {} and never recorded stopping. \
                 Nothing was monitored for {} until it started again.",
                prev.pid,
                when(prev.alive_at),
                span(now - prev.alive_at)
            ),
        ),
        Some((at, how)) => (
            "LK-SELF-003",
            "Leakky was not running",
            Severity::Low,
            format!(
                "Leakky was stopped at {} ({how}). Nothing was monitored for {} until it started again.",
                when(*at),
                span(now - at)
            ),
        ),
    };
    Finding {
        rule_id: rule_id.into(),
        title: title.into(),
        severity,
        ts: now,
        actor,
        confidence: Confidence::High,
        detail,
        tags: vec!["self-protection".into(), "monitoring-gap".into()],
        event_ids: vec![],
        steps: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unclean_and_clean_stops() {
        let d = std::env::temp_dir().join(format!("lg-rs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (mut t, f) = Tracker::start(&d, 1_000);
        assert!(f.is_none(), "first run ever");
        t.alive(60_000);
        // killed: no stop recorded
        let (mut t, f) = Tracker::start(&d, 3_660_000);
        let f = f.unwrap();
        assert_eq!(
            (f.rule_id.as_str(), f.severity),
            ("LK-SELF-002", Severity::Medium)
        );
        assert!(f.detail.contains("60 min"), "{}", f.detail);
        t.stopped(3_700_000, "Ctrl-C");
        let (_, f) = Tracker::start(&d, 3_760_000);
        let f = f.unwrap();
        assert_eq!(
            (f.rule_id.as_str(), f.severity),
            ("LK-SELF-003", Severity::Low)
        );
        assert!(
            f.detail.contains("Ctrl-C") && f.detail.contains("1 min"),
            "{}",
            f.detail
        );
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn last_cleanup_survives_restarts() {
        let d = std::env::temp_dir().join(format!("lk-rs-clean-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (mut t, _) = Tracker::start(&d, 1_000);
        assert_eq!(t.state.last_cleanup, None);
        t.cleaned(5_000);
        t.stopped(6_000, "Ctrl-C");
        let (t, _) = Tracker::start(&d, 7_000);
        assert_eq!(t.state.last_cleanup, Some(5_000));
        // an old run-state file without the field still loads
        std::fs::write(
            d.join("run-state.json"),
            r#"{"pid":1,"started_at":1,"alive_at":2,"stopped":null}"#,
        )
        .unwrap();
        let (t, gap) = Tracker::start(&d, 9_000);
        assert_eq!(t.state.last_cleanup, None);
        assert!(gap.is_some());
        std::fs::remove_dir_all(d).ok();
    }
}
