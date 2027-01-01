//! Declarative YAML rules. ARCHITECTURE §6.1.
//!
//! A rule file is a YAML list of rules. Within `when`, every field given must
//! match (AND); a list value matches if any element does (OR). `unless` is one
//! clause or a list of clauses; the rule is suppressed if any clause matches.
//!
//! Field semantics:
//! - `kind`: event type tag (`file_open`, `process_exec`, …).
//! - `path_glob`: any path of the event (file paths, both rename ends,
//!   persistence item path/program, malware path). Supports `!` negation.
//!   For `local_ipc` it is the socket path or XPC service name.
//! - `exe_glob` (alias `actor_exe`), `args_regex`, `signed`, `team_id`: the
//!   *subject* process; for `process_exec` that is the newly executed image.
//!   `args_regex` is matched against the space-joined argv. `signed: true`
//!   means "has an Apple Developer team ID or is an Apple platform binary"
//!   (ad-hoc signatures don't count); processes whose signing info was never
//!   observed match neither `true` nor `false`.
//! - `actor_kind`: kind of the resolved actor. `ancestor_kind`: kind of the
//!   actor or of anything in its chain (self-or-ancestor).
//! - `access`: `read` | `write` | `read_write` for `file_open`;
//!   `get_task` | `get_task_read` | `remote_thread_create` (macOS) |
//!   `memory` | `environment` (Linux) for `process_access`.
//! - `tcc_service`, `remote_port`, `remote_is_new`: TCC and network events.
//! - `change`: `added` | `updated` | `removed` | `present` for `inventory_changed`.
//! - `dyld_env_regex`: matched against the space-joined `DYLD_*` variables of
//!   a `process_exec` (e.g. `DYLD_INSERT_LIBRARIES=`).

use crate::attribution::{
    actor_kind, subject_pid, ActorResolver, ProcessInfo, ProcessTable, ACTOR_KINDS,
};
use crate::glob::GlobSet;
use crate::{describe, kind_name, KIND_NAMES};
use anyhow::{bail, Context, Result};
use lk_schema::{
    Actor, Attribution, Confidence, Event, EventKind, FileAccess, Finding, ProcessRef, Severity,
};
use regex::Regex;
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;

fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(x) => vec![x],
        OneOrMany::Many(v) => v,
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchDef {
    #[serde(default, deserialize_with = "one_or_many")]
    pub kind: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub path_glob: Vec<String>,
    #[serde(default, alias = "actor_exe", deserialize_with = "one_or_many")]
    pub exe_glob: Vec<String>,
    #[serde(default)]
    pub args_regex: Option<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub actor_kind: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub ancestor_kind: Vec<String>,
    #[serde(default)]
    pub signed: Option<bool>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub team_id: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub tcc_service: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub remote_port: Vec<u16>,
    #[serde(default)]
    pub remote_is_new: Option<bool>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub access: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub change: Vec<String>,
    #[serde(default)]
    pub dyld_env_regex: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    Match,
    NoMatch,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestProc {
    pub exe: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub signing_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
}

/// An inline rule test. `event` is an `lk_schema::Event` in YAML where `ts`,
/// `source` and pids may be omitted. `ancestors` are listed root first.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    #[serde(default)]
    pub name: Option<String>,
    pub expect: Expect,
    #[serde(default)]
    pub ancestors: Vec<TestProc>,
    #[serde(default)]
    pub remote_is_new: Option<bool>,
    pub event: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Plain-language "why this matters", shown in the dashboard.
    #[serde(default)]
    pub why: Option<String>,
    /// Plain-language "what to do about it".
    #[serde(default)]
    pub advice: Option<String>,
    /// Plain-language "this is often harmless when…", so people can judge.
    #[serde(default)]
    pub often_harmless: Option<String>,
    pub severity: Severity,
    pub when: MatchDef,
    #[serde(default, deserialize_with = "one_or_many")]
    pub unless: Vec<MatchDef>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub tests: Vec<RuleTest>,
}

fn yes() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Compiled form
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Matcher {
    kinds: Vec<String>,
    path: Option<GlobSet>,
    exe: Option<GlobSet>,
    args: Option<Regex>,
    actor_kind: Vec<String>,
    ancestor_kind: Vec<String>,
    signed: Option<bool>,
    team_id: Vec<String>,
    tcc: Option<GlobSet>,
    remote_port: Vec<u16>,
    remote_is_new: Option<bool>,
    access: Vec<String>,
    change: Vec<String>,
    dyld_env: Option<Regex>,
}

fn opt_glob(v: &[String]) -> Result<Option<GlobSet>> {
    (!v.is_empty()).then(|| GlobSet::new(v)).transpose()
}

impl Matcher {
    fn compile(m: &MatchDef) -> Result<Self> {
        for k in &m.kind {
            if !KIND_NAMES.contains(&k.as_str()) {
                bail!("unknown kind {k:?} (known: {})", KIND_NAMES.join(", "));
            }
        }
        for k in m.actor_kind.iter().chain(&m.ancestor_kind) {
            if !ACTOR_KINDS.contains(&k.as_str()) {
                bail!(
                    "unknown actor kind {k:?} (known: {})",
                    ACTOR_KINDS.join(", ")
                );
            }
        }
        for c in &m.change {
            if !["added", "updated", "removed", "present"].contains(&c.as_str()) {
                bail!("unknown change {c:?} (known: added, updated, removed, present)");
            }
        }
        const ACCESS: &[&str] = &[
            "read",
            "write",
            "read_write",
            "get_task",
            "get_task_read",
            "remote_thread_create",
            "memory",
            "environment",
        ];
        for a in &m.access {
            if !ACCESS.contains(&a.as_str()) {
                bail!("unknown access {a:?} (known: {})", ACCESS.join(", "));
            }
        }
        let me = Self {
            kinds: m.kind.clone(),
            path: opt_glob(&m.path_glob).context("path_glob")?,
            exe: opt_glob(&m.exe_glob).context("exe_glob")?,
            args: m
                .args_regex
                .as_deref()
                .map(Regex::new)
                .transpose()
                .context("args_regex")?,
            actor_kind: m.actor_kind.clone(),
            ancestor_kind: m.ancestor_kind.clone(),
            signed: m.signed,
            team_id: m.team_id.clone(),
            tcc: opt_glob(&m.tcc_service).context("tcc_service")?,
            remote_port: m.remote_port.clone(),
            remote_is_new: m.remote_is_new,
            access: m.access.clone(),
            change: m.change.clone(),
            dyld_env: m
                .dyld_env_regex
                .as_deref()
                .map(Regex::new)
                .transpose()
                .context("dyld_env_regex")?,
        };
        if me.is_empty() {
            bail!("clause has no conditions (it would match every event)");
        }
        Ok(me)
    }

    fn is_empty(&self) -> bool {
        self.kinds.is_empty()
            && self.path.is_none()
            && self.exe.is_none()
            && self.args.is_none()
            && self.actor_kind.is_empty()
            && self.ancestor_kind.is_empty()
            && self.signed.is_none()
            && self.team_id.is_empty()
            && self.tcc.is_none()
            && self.remote_port.is_empty()
            && self.remote_is_new.is_none()
            && self.access.is_empty()
            && self.change.is_empty()
            && self.dyld_env.is_none()
    }

    fn matches(&self, i: &MatchInput) -> bool {
        let ev = i.event;
        if !self.kinds.is_empty() && !self.kinds.iter().any(|k| k == kind_name(&ev.kind)) {
            return false;
        }
        if let Some(g) = &self.path {
            if !event_paths(&ev.kind).iter().any(|p| g.is_match(p)) {
                return false;
            }
        }
        let s = i.subject();
        if let Some(g) = &self.exe {
            if !s.exe.is_some_and(|e| g.is_match(e)) {
                return false;
            }
        }
        if let Some(r) = &self.args {
            if !r.is_match(&s.args.join(" ")) {
                return false;
            }
        }
        if let Some(want) = self.signed {
            // Unknown signing state (e.g. seeded from ps) matches neither.
            let known = s.is_platform_binary.is_some() || s.team_id.is_some();
            let signed = s.team_id.is_some() || s.is_platform_binary == Some(true);
            if !known || signed != want {
                return false;
            }
        }
        if !self.change.is_empty() {
            let EventKind::InventoryChanged { change, .. } = &ev.kind else {
                return false;
            };
            let c = match change {
                lk_schema::Change::Added => "added",
                lk_schema::Change::Updated => "updated",
                lk_schema::Change::Removed => "removed",
                lk_schema::Change::Present => "present",
            };
            if !self.change.iter().any(|x| x == c) {
                return false;
            }
        }
        if let Some(r) = &self.dyld_env {
            let EventKind::ProcessExec { dyld_env, .. } = &ev.kind else {
                return false;
            };
            if dyld_env.is_empty() || !r.is_match(&dyld_env.join(" ")) {
                return false;
            }
        }
        if !self.team_id.is_empty()
            && !s
                .team_id
                .is_some_and(|t| self.team_id.iter().any(|x| x == t))
        {
            return false;
        }
        if !self.actor_kind.is_empty() {
            let k = i.attribution.map(|a| actor_kind(&a.actor));
            if !k.is_some_and(|k| self.actor_kind.iter().any(|x| x == k)) {
                return false;
            }
        }
        if !self.ancestor_kind.is_empty() {
            let any = i.attribution.is_some_and(|a| {
                std::iter::once(&a.actor)
                    .chain(&a.chain)
                    .any(|c| self.ancestor_kind.iter().any(|x| x == actor_kind(c)))
            });
            if !any {
                return false;
            }
        }
        if !self.access.is_empty() {
            let a = match &ev.kind {
                EventKind::FileOpen { access, .. } => match access {
                    FileAccess::Read => "read",
                    FileAccess::Write => "write",
                    FileAccess::ReadWrite => "read_write",
                },
                EventKind::ProcessAccess { access, .. } => access.as_str(),
                _ => return false,
            };
            if !self.access.iter().any(|x| x == a) {
                return false;
            }
        }
        if let Some(g) = &self.tcc {
            let EventKind::TccModify { service, .. } = &ev.kind else {
                return false;
            };
            if !g.is_match(service) {
                return false;
            }
        }
        if !self.remote_port.is_empty() {
            let EventKind::NetConnection { remote, .. } = &ev.kind else {
                return false;
            };
            if !remote_port(remote).is_some_and(|p| self.remote_port.contains(&p)) {
                return false;
            }
        }
        if let Some(want) = self.remote_is_new {
            if i.remote_is_new != Some(want) {
                return false;
            }
        }
        true
    }
}

/// `1.2.3.4:443`, `[::1]:443` → 443
pub fn remote_port(remote: &str) -> Option<u16> {
    remote.rsplit_once(':')?.1.parse().ok()
}

pub fn event_paths(k: &EventKind) -> Vec<&str> {
    match k {
        EventKind::FileOpen { path, .. }
        | EventKind::FileWrite { path }
        | EventKind::FileUnlink { path }
        | EventKind::FileCreate { path } => vec![path],
        EventKind::FileRename { from, to } => vec![from, to],
        EventKind::PersistenceAdded { item } | EventKind::PersistenceRemoved { item } => item
            .path
            .iter()
            .chain(item.program.iter())
            .map(String::as_str)
            .collect(),
        EventKind::MalwareDetected { path, .. } => path.iter().map(String::as_str).collect(),
        EventKind::InventoryChanged { item, .. } => item.path.iter().map(String::as_str).collect(),
        EventKind::LocalIpc {
            path_or_service, ..
        } => vec![path_or_service],
        _ => vec![],
    }
}

/// What rules see of the subject process: the process table entry when we
/// have one (it carries argv from exec time), else the event's own ref.
pub struct Subject<'a> {
    pub exe: Option<&'a str>,
    pub args: &'a [String],
    pub signing_id: Option<&'a str>,
    pub team_id: Option<&'a str>,
    pub is_platform_binary: Option<bool>,
}

pub struct MatchInput<'a> {
    pub event: &'a Event,
    pub subject: Option<&'a ProcessInfo>,
    pub attribution: Option<&'a Attribution>,
    pub remote_is_new: Option<bool>,
}

impl MatchInput<'_> {
    pub fn subject(&self) -> Subject<'_> {
        if let Some(p) = self.subject {
            return Subject {
                exe: p.exe.as_deref(),
                args: &p.args,
                signing_id: p.signing_id.as_deref(),
                team_id: p.team_id.as_deref(),
                is_platform_binary: p.is_platform_binary,
            };
        }
        let r: &ProcessRef = match &self.event.kind {
            EventKind::ProcessExec { child, .. } => child,
            _ => &self.event.process,
        };
        Subject {
            exe: r.exe.as_deref(),
            args: &r.args,
            signing_id: r.signing_id.as_deref(),
            team_id: r.team_id.as_deref(),
            is_platform_binary: r.is_platform_binary,
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    pub def: RuleDef,
    /// File the rule came from, for error messages.
    pub source: String,
    when: Matcher,
    unless: Vec<Matcher>,
}

impl Rule {
    fn compile(def: RuleDef, source: &str) -> Result<Self> {
        let when = Matcher::compile(&def.when).with_context(|| format!("{}: when", def.id))?;
        let unless = def
            .unless
            .iter()
            .enumerate()
            .map(|(i, u)| Matcher::compile(u).with_context(|| format!("{}: unless[{i}]", def.id)))
            .collect::<Result<_>>()?;
        Ok(Self {
            def,
            source: source.to_owned(),
            when,
            unless,
        })
    }

    pub fn matches(&self, i: &MatchInput) -> bool {
        self.when.matches(i) && !self.unless.iter().any(|u| u.matches(i))
    }

    pub fn finding(&self, i: &MatchInput) -> Finding {
        let (actor, confidence) = match i.attribution {
            Some(a) => (a.actor.clone(), a.confidence),
            None => (fallback_actor(i.event), Confidence::Low),
        };
        Finding {
            rule_id: self.def.id.clone(),
            title: self.def.title.clone(),
            severity: self.def.severity,
            ts: i.event.ts,
            actor,
            confidence,
            detail: describe(i.event),
            tags: self.def.tags.clone(),
            event_ids: vec![],
            steps: vec![],
        }
    }
}

pub fn fallback_actor(ev: &Event) -> Actor {
    Actor::Binary {
        exe: ev
            .process
            .exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ev.process.pid)),
        signing_id: ev.process.signing_id.clone(),
    }
}

#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

#[derive(Debug)]
pub struct TestOutcome {
    pub rule_id: String,
    pub name: String,
    pub passed: bool,
    pub message: Option<String>,
}

impl RuleSet {
    /// Parse and compile rule files given as (name, yaml text). Rejects unknown
    /// fields, bad globs/regexes and duplicate ids.
    /// Test-coverage policy for rules. Exceptions (`unless`) are how a
    /// detection gets quietly weakened ("just fixing a false positive"), so
    /// every rule must show what it catches, and a rule with N exceptions
    /// needs at least N `no_match` tests showing what each one lets through.
    pub fn coverage_problems(&self) -> Vec<String> {
        let mut out = vec![];
        for r in &self.rules {
            let d = &r.def;
            let matches = d.tests.iter().filter(|t| t.expect == Expect::Match).count();
            let skips = d
                .tests
                .iter()
                .filter(|t| t.expect == Expect::NoMatch)
                .count();
            if matches == 0 {
                out.push(format!(
                    "{}: no `expect: match` test showing what it catches",
                    d.id
                ));
            }
            if skips < d.unless.len() {
                out.push(format!(
                    "{}: {} exception(s) in `unless` but only {skips} `expect: no_match` test(s)",
                    d.id,
                    d.unless.len()
                ));
            }
        }
        out
    }

    pub fn from_sources(files: &[(String, String)]) -> Result<Self> {
        let mut rules = vec![];
        let mut ids = HashSet::new();
        for (name, text) in files {
            let defs: Vec<RuleDef> =
                serde_saphyr::from_str(text).with_context(|| format!("parsing {name}"))?;
            for def in defs {
                if !ids.insert(def.id.clone()) {
                    bail!("{name}: duplicate rule id {}", def.id);
                }
                rules.push(Rule::compile(def, name).with_context(|| format!("in {name}"))?);
            }
        }
        Ok(Self { rules })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn evaluate(&self, i: &MatchInput) -> Vec<Finding> {
        self.rules
            .iter()
            .filter(|r| r.def.enabled && r.matches(i))
            .map(|r| r.finding(i))
            .collect()
    }

    /// Pre-filter support (ARCHITECTURE §4.1 step 3): could any enabled rule
    /// care about a file event of this kind on this path? Rules that match the
    /// kind without a path glob make every path interesting.
    /// Could any enabled rule match an event of this kind at all?
    pub fn kind_of_interest(&self, kind: &str) -> bool {
        self.rules
            .iter()
            .filter(|r| r.def.enabled)
            .any(|r| r.when.kinds.is_empty() || r.when.kinds.iter().any(|k| k == kind))
    }

    pub fn path_of_interest(&self, kind: &str, path: &str) -> bool {
        self.rules.iter().filter(|r| r.def.enabled).any(|r| {
            let w = &r.when;
            (w.kinds.is_empty() || w.kinds.iter().any(|k| k == kind))
                && w.path.as_ref().is_none_or(|g| g.is_match(path))
        })
    }

    /// Run every rule's inline tests through real attribution.
    pub fn run_tests(&self, resolver: &ActorResolver) -> Vec<TestOutcome> {
        let mut out = vec![];
        for rule in &self.rules {
            for (n, t) in rule.def.tests.iter().enumerate() {
                let name = t.name.clone().unwrap_or_else(|| format!("test #{}", n + 1));
                let res = run_one(rule, t, resolver);
                out.push(match res {
                    Ok(matched) => {
                        let passed = matched == (t.expect == Expect::Match);
                        TestOutcome {
                            rule_id: rule.def.id.clone(),
                            name,
                            passed,
                            message: (!passed).then(|| {
                                format!(
                                    "expected {:?}, got {}",
                                    t.expect,
                                    if matched { "match" } else { "no match" }
                                )
                            }),
                        }
                    }
                    Err(e) => TestOutcome {
                        rule_id: rule.def.id.clone(),
                        name,
                        passed: false,
                        message: Some(format!("{e:#}")),
                    },
                });
            }
        }
        out
    }
}

const TEST_PID: i64 = 1000;

fn run_one(rule: &Rule, t: &RuleTest, resolver: &ActorResolver) -> Result<bool> {
    use serde_json::{Map as Mapping, Value};
    let mut table = ProcessTable::new();
    let mut parent: i32 = 1;
    for (i, a) in t.ancestors.iter().enumerate() {
        let pid = 100 + i as i32;
        table.upsert(
            &ProcessRef {
                pid,
                ppid: Some(parent),
                exe: Some(a.exe.clone()),
                args: a.args.clone(),
                cwd: a.cwd.clone(),
                signing_id: a.signing_id.clone(),
                team_id: a.team_id.clone(),
                ..Default::default()
            },
            0,
        );
        parent = pid;
    }
    let mut ev = t.event.clone();
    let Value::Object(m) = &mut ev else {
        bail!("test event must be a mapping")
    };
    m.entry("ts").or_insert(Value::Number(0.into()));
    m.entry("source").or_insert(Value::String("replay".into()));
    let fill_proc = |p: &mut Value| -> Result<()> {
        let Value::Object(pm) = p else {
            bail!("process must be a mapping")
        };
        pm.entry("pid").or_insert(Value::Number(TEST_PID.into()));
        pm.entry("ppid")
            .or_insert(Value::Number(i64::from(parent).into()));
        Ok(())
    };
    fill_proc(m.entry("process").or_insert(Value::Object(Mapping::new())))?;
    if let Some(Value::Object(kind)) = m.get_mut("kind") {
        if let Some(child) = kind.get_mut("child") {
            fill_proc(child)?;
        }
    }
    let ev: Event = serde_json::from_value(ev).context("test event is not a valid Event")?;
    table.observe(&ev);
    let pid = subject_pid(&ev);
    let attribution = resolver.resolve(&table, pid);
    let input = MatchInput {
        event: &ev,
        subject: table.get(pid),
        attribution: attribution.as_ref(),
        remote_is_new: t.remote_is_new,
    };
    Ok(rule.matches(&input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::ActorsConfig;

    const RULES: &str = r#"
- id: T-1
  title: ssh key read
  severity: high
  when:
    kind: file_open
    path_glob: ["~/.ssh/id_*", "!~/.ssh/*.pub"]
  unless:
    actor_exe: [/usr/bin/ssh]
  tags: [credential-access]
  tests:
    - expect: match
      event: {process: {exe: /bin/cat}, kind: {type: file_open, path: /Users/a/.ssh/id_rsa, access: read}}
    - expect: no_match
      event: {process: {exe: /usr/bin/ssh}, kind: {type: file_open, path: /Users/a/.ssh/id_rsa, access: read}}
    - expect: no_match
      event: {process: {exe: /bin/cat}, kind: {type: file_open, path: /Users/a/.ssh/id_rsa.pub, access: read}}
- id: T-2
  title: agent curl
  severity: medium
  when: {kind: process_exec, exe_glob: "**/curl", ancestor_kind: ai_agent}
  tests:
    - expect: match
      ancestors: [{exe: /opt/homebrew/bin/node, args: [node, /opt/homebrew/bin/claude]}]
      event: {process: {exe: /bin/zsh}, kind: {type: process_exec, child: {exe: /usr/bin/curl, args: [curl, x]}}}
    - expect: no_match
      ancestors: [{exe: /bin/zsh}]
      event: {process: {exe: /bin/zsh}, kind: {type: process_exec, child: {exe: /usr/bin/curl}}}
"#;

    fn resolver() -> ActorResolver {
        let cfg =
            ActorsConfig::from_yaml("ai_agents: [{name: claude-code, args_regex: '(^|/)claude$'}]")
                .unwrap();
        ActorResolver::new(&cfg).unwrap()
    }

    #[test]
    fn inline_tests_pass() {
        let rs = RuleSet::from_sources(&[("t.yaml".into(), RULES.into())]).unwrap();
        let out = rs.run_tests(&resolver());
        assert_eq!(out.len(), 5);
        for o in &out {
            assert!(o.passed, "{} {}: {:?}", o.rule_id, o.name, o.message);
        }
    }

    #[test]
    fn path_of_interest() {
        let rs = RuleSet::from_sources(&[("t.yaml".into(), RULES.into())]).unwrap();
        assert!(rs.path_of_interest("file_open", "/Users/a/.ssh/id_rsa"));
        assert!(!rs.path_of_interest("file_open", "/Users/a/src/main.rs"));
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            ("- {id: X, title: t, severity: high, when: {kind: file_opn}}", "unknown kind"),
            ("- {id: X, title: t, severity: high, when: {knd: file_open}}", "unknown field"),
            ("- {id: X, title: t, severity: high, when: {}}", "no conditions"),
            ("- {id: X, title: t, severity: high, when: {args_regex: '('}}", "args_regex"),
            ("- {id: X, title: t, severity: high, when: {actor_kind: robot}}", "unknown actor kind"),
            (
                "- {id: X, title: t, severity: high, when: {kind: file_open}}\n- {id: X, title: t, severity: low, when: {kind: file_open}}",
                "duplicate",
            ),
        ];
        for (yaml, want) in cases {
            let err = format!(
                "{:#}",
                RuleSet::from_sources(&[("x.yaml".into(), yaml.into())]).unwrap_err()
            );
            assert!(err.contains(want), "{want:?} not in {err:?}");
        }
    }

    #[test]
    fn remote_ports() {
        assert_eq!(remote_port("1.2.3.4:443"), Some(443));
        assert_eq!(remote_port("[::1]:8080"), Some(8080));
        assert_eq!(remote_port("nope"), None);
    }
}
