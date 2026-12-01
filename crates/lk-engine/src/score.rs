//! Per-actor risk with exponential decay. ARCHITECTURE §6.4.
//!
//! `risk(actor) = Σ severity_weight(finding) · e^(−Δt/τ)`, τ = 24 h.

use lk_schema::{Severity, TsMs};
use std::collections::HashMap;

pub const TAU_MS: f64 = 24.0 * 60.0 * 60.0 * 1000.0;

#[derive(Debug, Default)]
pub struct RiskScores {
    /// actor key → (score as of `ts`, ts)
    map: HashMap<String, (f64, TsMs)>,
}

fn decay(score: f64, from: TsMs, to: TsMs) -> f64 {
    score * (-((to - from) as f64) / TAU_MS).exp()
}

impl RiskScores {
    pub fn add(&mut self, key: &str, sev: Severity, ts: TsMs) -> f64 {
        let w = sev.weight();
        let e = self.map.entry(key.to_owned()).or_insert((0.0, ts));
        if ts >= e.1 {
            *e = (decay(e.0, e.1, ts) + w, ts);
        } else {
            // out-of-order finding: decay it to our reference time instead
            e.0 += decay(w, ts, e.1);
        }
        e.0
    }

    pub fn get(&self, key: &str, now: TsMs) -> f64 {
        self.map
            .get(key)
            .map_or(0.0, |&(s, t)| if now >= t { decay(s, t, now) } else { s })
    }

    /// Highest-risk actors at `now`, descending.
    pub fn top(&self, now: TsMs, n: usize) -> Vec<(String, f64)> {
        let mut v: Vec<_> = self
            .map
            .keys()
            .map(|k| (k.clone(), self.get(k, now)))
            .filter(|(_, s)| *s > 0.0)
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyPolicy {
    Immediate,
    HourlyDigest,
    UiOnly,
}

/// Default policy (open question 2 in the design doc): high+ immediately,
/// medium in an hourly digest, low/info in the UI only.
pub fn notify_policy(sev: Severity) -> NotifyPolicy {
    match sev {
        Severity::Critical | Severity::High => NotifyPolicy::Immediate,
        Severity::Medium => NotifyPolicy::HourlyDigest,
        Severity::Low | Severity::Info => NotifyPolicy::UiOnly,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decays_by_e_per_tau() {
        let mut r = RiskScores::default();
        r.add("a", Severity::High, 0);
        assert!((r.get("a", 0) - 20.0).abs() < 1e-9);
        assert!((r.get("a", TAU_MS as i64) - 20.0 / std::f64::consts::E).abs() < 1e-9);
        r.add("a", Severity::Low, TAU_MS as i64);
        assert!((r.get("a", TAU_MS as i64) - (20.0 / std::f64::consts::E + 1.0)).abs() < 1e-9);
    }

    #[test]
    fn top_orders_by_risk() {
        let mut r = RiskScores::default();
        r.add("low", Severity::Low, 0);
        r.add("crit", Severity::Critical, 0);
        r.add("info", Severity::Info, 0);
        let t = r.top(0, 10);
        assert_eq!(
            t.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            ["crit", "low"]
        );
    }

    #[test]
    fn policy() {
        assert_eq!(notify_policy(Severity::Critical), NotifyPolicy::Immediate);
        assert_eq!(notify_policy(Severity::Medium), NotifyPolicy::HourlyDigest);
        assert_eq!(notify_policy(Severity::Info), NotifyPolicy::UiOnly);
    }
}
