//! Per-actor learned behaviour. ARCHITECTURE §6.2.
//!
//! Keyed by `Actor::key()` (stable identity, never pid). During the learning
//! window novelty is `info`; afterwards it is `low`. When an IDE extension's
//! version changes, the learning clock restarts but the pre-update sets are
//! kept: anything new during the next window is a `medium` "behaviour changed
//! after update" finding, because an update is the classic supply-chain moment.

use lk_schema::{Actor, Confidence, Finding, Severity, TsMs};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Limits, so a program can't grow memory and the DB without bound by
/// running thousands of uniquely named binaries or contacting thousands of
/// addresses. Real use is far below both (a busy Mac: a few hundred actors,
/// tens to hundreds of endpoints each).
pub const MAX_ACTORS: usize = 20_000;
pub const MAX_FEATURES: usize = 2_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActorBaseline {
    pub first_seen: TsMs,
    /// Last event from this actor (decides who is forgotten first at the limit).
    #[serde(default)]
    pub last_seen: TsMs,
    /// Start of the current learning window (first_seen, or last update).
    pub learning_since: TsMs,
    pub version: Option<String>,
    /// Set when the window was restarted by a version change.
    pub after_update: bool,
    pub remotes: BTreeSet<String>,
    pub children: BTreeSet<String>,
    /// Rule ids of sensitive-path rules this actor has triggered.
    pub path_classes: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub enum Feature {
    /// (baseline key, what to show): learned by address block, shown by
    /// website name when known, so the baseline never becomes a list of the
    /// sites a program visited.
    Remote(String, String),
    Child(String),
    PathClass(String),
}

impl Feature {
    fn label(&self) -> (&'static str, &'static str, &str) {
        match self {
            Feature::Remote(_, shown) => ("LK-BASE-001", "New network endpoint for actor", shown),
            Feature::Child(c) => ("LK-BASE-003", "New child process for actor", c),
            Feature::PathClass(p) => ("LK-BASE-004", "New sensitive path class for actor", p),
        }
    }
}

/// Endpoint identity for baselines: hostname when known, else IPv4 /24 or the
/// first three IPv6 groups, so CDN churn within a block isn't "new".
pub fn endpoint_key(remote: &str, host: Option<&str>) -> String {
    if let Some(h) = host.filter(|h| !h.is_empty()) {
        return h.to_ascii_lowercase();
    }
    let ip = match remote.rsplit_once(':') {
        Some((ip, port)) if port.parse::<u16>().is_ok() => ip,
        _ => remote,
    };
    let ip = ip.trim_start_matches('[').trim_end_matches(']');
    if ip.contains(':') {
        let g: Vec<&str> = ip.split(':').take(3).collect();
        format!("{}::/48", g.join(":"))
    } else {
        match ip.rsplit_once('.').map(|x| x.0) {
            Some(net) => format!("{net}.0/24"),
            None => ip.to_owned(),
        }
    }
}

#[derive(Debug)]
pub struct Baselines {
    map: HashMap<String, ActorBaseline>,
    pub learning_ms: i64,
    /// Actors forgotten at the limit, for the store to delete.
    pub evicted: Vec<String>,
}

impl Default for Baselines {
    fn default() -> Self {
        Self::new(7 * DAY_MS)
    }
}

impl Baselines {
    pub fn new(learning_ms: i64) -> Self {
        Self {
            map: HashMap::new(),
            learning_ms,
            evicted: vec![],
        }
    }

    pub fn get(&self, key: &str) -> Option<&ActorBaseline> {
        self.map.get(key)
    }

    pub fn import(&mut self, key: String, b: ActorBaseline) {
        self.map.insert(key, b);
    }

    pub fn export(&self) -> impl Iterator<Item = (&String, &ActorBaseline)> {
        self.map.iter()
    }

    /// Ensure the actor exists; handle version changes. Call once per event.
    pub fn touch(&mut self, actor: &Actor, ts: TsMs) {
        let version = match actor {
            Actor::IdeExtension { version, .. } => version.clone(),
            _ => None,
        };
        let b = self
            .map
            .entry(actor.key())
            .or_insert_with(|| ActorBaseline {
                first_seen: ts,
                learning_since: ts,
                version: version.clone(),
                ..Default::default()
            });
        b.last_seen = b.last_seen.max(ts);
        if version.is_some() && b.version.is_some() && version != b.version {
            b.version = version;
            b.learning_since = ts;
            b.after_update = true;
        }
        if self.map.len() > MAX_ACTORS {
            self.evict();
        }
    }

    /// Forget the least recently seen tenth. They start learning again if
    /// they come back.
    fn evict(&mut self) {
        let mut by_age: Vec<(TsMs, String)> = self
            .map
            .iter()
            .map(|(k, b)| (b.last_seen, k.clone()))
            .collect();
        by_age.sort_unstable();
        for (_, k) in by_age.into_iter().take(MAX_ACTORS / 10) {
            self.map.remove(&k);
            self.evicted.push(k);
        }
    }

    pub fn is_learning(&self, key: &str, ts: TsMs) -> bool {
        self.map
            .get(key)
            .is_none_or(|b| ts - b.learning_since < self.learning_ms)
    }

    pub fn is_new(&self, key: &str, f: &Feature) -> bool {
        let Some(b) = self.map.get(key) else {
            return true;
        };
        match f {
            Feature::Remote(r, _) => !b.remotes.contains(r),
            Feature::Child(c) => !b.children.contains(c),
            Feature::PathClass(p) => !b.path_classes.contains(p),
        }
    }

    /// Record a feature; returns a novelty finding if it was new.
    pub fn observe(
        &mut self,
        actor: &Actor,
        confidence: Confidence,
        f: Feature,
        ts: TsMs,
    ) -> Option<Finding> {
        let key = actor.key();
        if !self.is_new(&key, &f) {
            return None;
        }
        let learning = self.is_learning(&key, ts);
        let b = self.map.entry(key).or_default();
        let after_update = b.after_update;
        // At the limit the feature is still reported, just not remembered.
        let set = match &f {
            Feature::Remote(..) => &mut b.remotes,
            Feature::Child(_) => &mut b.children,
            Feature::PathClass(_) => &mut b.path_classes,
        };
        if set.len() < MAX_FEATURES {
            let (Feature::Remote(v, _) | Feature::Child(v) | Feature::PathClass(v)) = &f;
            set.insert(v.clone());
        }
        let (id, title, what) = f.label();
        let (rule_id, title, severity) = match (learning, after_update) {
            (true, true) => (
                "LK-BASE-002",
                "Behaviour changed after update",
                Severity::Medium,
            ),
            (true, false) => (id, title, Severity::Info),
            (false, _) => (id, title, Severity::Low),
        };
        Some(Finding {
            rule_id: rule_id.into(),
            title: title.into(),
            severity,
            ts,
            actor: actor.clone(),
            confidence,
            detail: format!(
                "{} {what}{}",
                f_kind(&f),
                if learning && !after_update {
                    " (still learning what's normal)"
                } else {
                    ""
                }
            ),
            tags: vec!["baseline".into()],
            event_ids: vec![],
            steps: vec![],
        })
    }
}

fn f_kind(f: &Feature) -> &'static str {
    match f {
        Feature::Remote(..) => "first connection to",
        Feature::Child(_) => "first time it started",
        Feature::PathClass(_) => "first time it touched a file covered by",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Actor {
        Actor::AiAgent { name: "a".into() }
    }

    #[test]
    fn learning_then_low() {
        let mut b = Baselines::new(1000);
        b.touch(&agent(), 0);
        let f = b
            .observe(
                &agent(),
                Confidence::High,
                Feature::Remote("x.com".into(), "x.com".into()),
                10,
            )
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(b
            .observe(
                &agent(),
                Confidence::High,
                Feature::Remote("x.com".into(), "x.com".into()),
                20
            )
            .is_none());
        let f = b
            .observe(
                &agent(),
                Confidence::High,
                Feature::Remote("y.com".into(), "y.com".into()),
                2000,
            )
            .unwrap();
        assert_eq!(f.severity, Severity::Low);
    }

    #[test]
    fn version_change_flags_new_behaviour() {
        let ext = |v: &str| Actor::IdeExtension {
            ide: "vscode".into(),
            extension_id: "p.e".into(),
            version: Some(v.into()),
        };
        let mut b = Baselines::new(1000);
        b.touch(&ext("1.0"), 0);
        b.observe(
            &ext("1.0"),
            Confidence::High,
            Feature::Remote("api.p.dev".into(), "api.p.dev".into()),
            1,
        );
        b.touch(&ext("1.1"), 5000);
        assert!(b
            .observe(
                &ext("1.1"),
                Confidence::High,
                Feature::Remote("api.p.dev".into(), "api.p.dev".into()),
                5001
            )
            .is_none());
        let f = b
            .observe(
                &ext("1.1"),
                Confidence::High,
                Feature::Remote("evil.example".into(), "evil.example".into()),
                5002,
            )
            .unwrap();
        assert_eq!(
            (f.rule_id.as_str(), f.severity),
            ("LK-BASE-002", Severity::Medium)
        );
    }

    #[test]
    fn actors_and_features_are_bounded() {
        let mut b = Baselines::default();
        for i in 0..(MAX_ACTORS + 500) {
            let a = Actor::Binary {
                exe: format!("/tmp/r{i}"),
                signing_id: None,
            };
            b.touch(&a, i as i64);
        }
        assert!(b.map.len() <= MAX_ACTORS);
        assert!(
            b.evicted.contains(&"bin:/tmp/r0".to_owned())
                || b.evicted.iter().any(|k| k.ends_with("/tmp/r0")),
            "oldest forgotten first"
        );
        let a = agent();
        b.touch(&a, 0);
        for i in 0..(MAX_FEATURES + 100) {
            b.observe(
                &a,
                Confidence::High,
                Feature::Remote(format!("10.0.{i}.0/24"), String::new()),
                1,
            );
        }
        assert_eq!(b.get(&a.key()).unwrap().remotes.len(), MAX_FEATURES);
    }

    #[test]
    fn endpoint_keys() {
        assert_eq!(endpoint_key("203.0.113.50:443", None), "203.0.113.0/24");
        assert_eq!(
            endpoint_key("203.0.113.50:443", Some("Paste.Example.NET")),
            "paste.example.net"
        );
        assert_eq!(
            endpoint_key("[2606:4700:10::1]:443", None),
            "2606:4700:10::/48"
        );
    }
}
