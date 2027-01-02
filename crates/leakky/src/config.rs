//! Locating and loading rules + actor config.
//!
//! Search order: `--rules <dir>` → `./rules` (dev checkout) → the installed
//! dir → the copies embedded in the binary at build time.

use anyhow::{Context, Result};
use lk_engine::attribution::{ActorResolver, ActorsConfig};
use lk_engine::rules::RuleSet;
use std::path::{Path, PathBuf};

pub use lk_sensors::platform::RULES_DIR as INSTALLED_RULES_DIR;

/// Without the rules' tests: see build.rs.
const EMBEDDED: [(&str, &str); 3] = [
    (
        "default.yaml",
        include_str!(concat!(env!("OUT_DIR"), "/default.yaml")),
    ),
    (
        "linux.yaml",
        include_str!(concat!(env!("OUT_DIR"), "/linux.yaml")),
    ),
    (
        "macos.yaml",
        include_str!(concat!(env!("OUT_DIR"), "/macos.yaml")),
    ),
];
const EMBEDDED_ACTORS: &str = include_str!("../../../rules/actors.yaml");

pub struct Loaded {
    pub rules: RuleSet,
    pub actors: ActorsConfig,
    /// Where they came from, for display.
    pub origin: String,
    /// The rules directory, when not embedded (the daemon checks who can write it).
    pub dir: Option<PathBuf>,
}

impl Loaded {
    pub fn resolver(&self) -> Result<ActorResolver> {
        ActorResolver::new(&self.actors)
    }
}

fn pick_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = explicit {
        return Some(d.to_owned());
    }
    [PathBuf::from("rules"), PathBuf::from(INSTALLED_RULES_DIR)]
        .into_iter()
        .find(|d| d.join("default.yaml").is_file())
}

/// Every `*.yaml` in `dir` except `actors.yaml`, sorted by name (so
/// `default.yaml` loads before `local.yaml`).
fn rule_files(dir: &Path) -> Result<Vec<(String, String)>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading rules dir {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().is_some_and(|x| x == "yaml" || x == "yml")
                && p.file_stem().is_some_and(|s| s != "actors")
        })
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            Ok((
                p.display().to_string(),
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?,
            ))
        })
        .collect()
}

pub fn load(explicit: Option<&Path>) -> Result<Loaded> {
    match pick_dir(explicit) {
        Some(dir) => {
            let files = rule_files(&dir)?;
            let rules = RuleSet::from_sources(&files)?;
            let actors_path = dir.join("actors.yaml");
            let actors = if actors_path.is_file() {
                ActorsConfig::from_yaml(&std::fs::read_to_string(&actors_path)?)
                    .with_context(|| actors_path.display().to_string())?
            } else {
                ActorsConfig::from_yaml(EMBEDDED_ACTORS)?
            };
            Ok(Loaded {
                rules,
                actors,
                origin: dir.display().to_string(),
                dir: Some(dir),
            })
        }
        None => Ok(Loaded {
            rules: RuleSet::from_sources(
                &EMBEDDED.map(|(name, text)| (format!("<embedded>/{name}"), text.to_owned())),
            )?,
            actors: ActorsConfig::from_yaml(EMBEDDED_ACTORS)?,
            origin: "embedded defaults".into(),
            dir: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rules_are_the_same_rules_without_their_tests() {
        let full = [
            include_str!("../../../rules/default.yaml"),
            include_str!("../../../rules/linux.yaml"),
            include_str!("../../../rules/macos.yaml"),
        ];
        let load = |t: [&str; 3]| {
            RuleSet::from_sources(&t.map(|t| (String::from("t"), t.to_owned()))).unwrap()
        };
        let (full, shipped) = (load(full), load(EMBEDDED.map(|(_, t)| t)));
        assert_eq!(full.len(), shipped.len());
        for (a, b) in full.rules().iter().zip(shipped.rules()) {
            assert!(b.def.tests.is_empty());
            let mut a = a.def.clone();
            a.tests.clear();
            assert_eq!(format!("{a:?}"), format!("{:?}", b.def));
        }
        assert!(EMBEDDED.iter().all(|(_, t)| !t.contains("event:")));
    }
}
