//! Attribution: pid → process tree → most specific actor. ARCHITECTURE §5.
//!
//! [`ProcessTable`] is fed every event (exec/fork/exit build the tree; any other
//! event's `process` fills in processes we haven't seen). [`ActorResolver`] walks
//! from a process toward the root and picks the first specific actor:
//! MCP server → IDE extension → extension host → AI agent → app bundle,
//! falling back to the bare binary.

use crate::glob::GlobSet;
use anyhow::{Context, Result};
use lk_schema::{Actor, Attribution, Confidence, Event, EventKind, ProcessRef, TsMs};
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------
// Process table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: i32,
    pub pidversion: Option<u32>,
    pub ppid: Option<i32>,
    pub responsible_pid: Option<i32>,
    pub exe: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub is_platform_binary: Option<bool>,
    /// Effective uid (which user's process it is).
    pub uid: Option<u32>,
    pub start_ts: TsMs,
    pub exited_ts: Option<TsMs>,
}

impl ProcessInfo {
    fn from_ref(p: &ProcessRef, ts: TsMs) -> Self {
        Self {
            pid: p.pid,
            pidversion: p.pidversion,
            ppid: p.ppid,
            responsible_pid: p.responsible_pid,
            exe: p.exe.clone(),
            args: p.args.clone(),
            cwd: p.cwd.clone(),
            signing_id: p.signing_id.clone(),
            team_id: p.team_id.clone(),
            is_platform_binary: p.is_platform_binary,
            uid: p.uid,
            start_ts: ts,
            exited_ts: None,
        }
    }

    /// Fill in what the sensor told us without discarding what we already know
    /// (e.g. args from an earlier exec, which ES only reports at exec time).
    fn merge(&mut self, p: &ProcessRef) {
        fn take<T: Clone>(dst: &mut Option<T>, src: &Option<T>) {
            if src.is_some() {
                dst.clone_from(src);
            }
        }
        take(&mut self.pidversion, &p.pidversion);
        take(&mut self.ppid, &p.ppid);
        take(&mut self.responsible_pid, &p.responsible_pid);
        take(&mut self.exe, &p.exe);
        take(&mut self.cwd, &p.cwd);
        take(&mut self.signing_id, &p.signing_id);
        take(&mut self.team_id, &p.team_id);
        take(&mut self.is_platform_binary, &p.is_platform_binary);
        take(&mut self.uid, &p.uid);
        if !p.args.is_empty() {
            self.args.clone_from(&p.args);
        }
    }

    pub fn exe_name(&self) -> &str {
        self.exe
            .as_deref()
            .map_or("?", |e| e.rsplit('/').next().unwrap_or(e))
    }
}

#[derive(Debug, Default)]
pub struct ProcessTable {
    procs: HashMap<i32, ProcessInfo>,
}

/// The process an event is "about": for exec, the newly executed image.
pub fn subject_pid(ev: &Event) -> i32 {
    match &ev.kind {
        EventKind::ProcessExec { child, .. } => child.pid,
        _ => ev.process.pid,
    }
}

impl ProcessTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    pub fn get(&self, pid: i32) -> Option<&ProcessInfo> {
        self.procs.get(&pid)
    }

    /// Insert or refresh a process. A different pidversion means the pid was
    /// reused, so the old entry is replaced rather than merged.
    pub fn upsert(&mut self, p: &ProcessRef, ts: TsMs) {
        match self.procs.get_mut(&p.pid) {
            Some(cur)
                if cur.pidversion.is_some()
                    && p.pidversion.is_some()
                    && cur.pidversion != p.pidversion =>
            {
                *cur = ProcessInfo::from_ref(p, ts);
            }
            Some(cur) => cur.merge(p),
            None => {
                self.procs.insert(p.pid, ProcessInfo::from_ref(p, ts));
            }
        }
    }

    /// Update the tree from one event. Call before resolving attribution.
    pub fn observe(&mut self, ev: &Event) {
        self.upsert(&ev.process, ev.ts);
        match &ev.kind {
            EventKind::ProcessFork { child_pid } => {
                let mut child = self.procs.get(&ev.process.pid).cloned().unwrap_or_default();
                child.pid = *child_pid;
                child.pidversion = None;
                child.ppid = Some(ev.process.pid);
                child.start_ts = ev.ts;
                child.exited_ts = None;
                self.procs.insert(*child_pid, child);
            }
            EventKind::ProcessExec { child, .. } => {
                // Same pid, new image: replace image fields, keep tree links.
                let prev = self.procs.remove(&child.pid);
                let mut info = ProcessInfo::from_ref(child, ev.ts);
                if let Some(prev) = prev {
                    info.ppid = child.ppid.or(prev.ppid);
                    info.responsible_pid = child.responsible_pid.or(prev.responsible_pid);
                    info.start_ts = prev.start_ts;
                    info.cwd = child.cwd.clone().or(prev.cwd);
                }
                self.procs.insert(child.pid, info);
            }
            _ => {}
        }
    }

    /// Mark exits after detection ran, so the exit event itself still attributes.
    pub fn observe_after(&mut self, ev: &Event) {
        if let EventKind::ProcessExit { .. } = ev.kind {
            if let Some(p) = self.procs.get_mut(&ev.process.pid) {
                p.exited_ts = Some(ev.ts);
            }
        }
    }

    /// Drop processes that exited more than `grace_ms` ago. The grace keeps
    /// late events from children attributable after their parent is gone.
    pub fn gc(&mut self, now: TsMs, grace_ms: i64) {
        self.procs
            .retain(|_, p| p.exited_ts.is_none_or(|t| now - t < grace_ms));
    }

    fn parent_of(&self, p: &ProcessInfo) -> Option<i32> {
        // Processes spawned via launchd/XPC have ppid 1; the ES responsible
        // pid is the process that actually asked for them.
        match (p.ppid, p.responsible_pid) {
            (Some(pp), _) if pp > 1 => Some(pp),
            (_, Some(rp)) if rp > 1 && rp != p.pid => Some(rp),
            _ => None,
        }
    }

    /// Ancestry, nearest first, starting with `pid` itself. `truncated` is true
    /// when the walk hit a pid we never saw (it started before us).
    pub fn ancestry(&self, pid: i32) -> (Vec<&ProcessInfo>, bool) {
        let mut out = vec![];
        let mut seen = HashSet::new();
        let mut cur = pid;
        loop {
            let Some(p) = self.procs.get(&cur) else {
                return (out, true);
            };
            if !seen.insert(cur) || out.len() >= 64 {
                return (out, true);
            }
            out.push(p);
            match self.parent_of(p) {
                Some(next) => cur = next,
                None => return (out, false),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Actor config (rules/actors.yaml)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorsConfig {
    #[serde(default)]
    pub ai_agents: Vec<AgentSpec>,
    #[serde(default)]
    pub ides: Vec<IdeSpec>,
    /// Static entries; the inventory sensor adds discovered ones at runtime (M5).
    #[serde(default)]
    pub mcp_servers: Vec<McpServerSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSpec {
    pub name: String,
    #[serde(default)]
    pub exe_glob: Vec<String>,
    /// Matched against argv[0..=2] (interpreter + script), not the whole command
    /// line, so `vim notes/claude` is not mistaken for the agent.
    #[serde(default)]
    pub args_regex: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeSpec {
    pub name: String,
    #[serde(default)]
    pub extension_host_exe_glob: Vec<String>,
    /// e.g. `~/.vscode/extensions`
    #[serde(default)]
    pub extension_dirs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    /// Config that declared it: claude-code, cursor, codex, …
    pub client: String,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

impl ActorsConfig {
    pub fn from_yaml(s: &str) -> Result<Self> {
        serde_saphyr::from_str(s).context("parsing actors config")
    }
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

struct AgentMatcher {
    name: String,
    exe: Option<GlobSet>,
    args: Option<Regex>,
}

struct IdeMatcher {
    name: String,
    host: Option<GlobSet>,
    /// One regex per extension dir; capture 1 is the extension's directory.
    /// Built from the part after `~`, with `*` matching one path segment
    /// (JetBrains keeps plugins under `JetBrains/<Product>/plugins`).
    markers: Vec<Regex>,
}

struct McpMatcher {
    client: String,
    name: String,
    needle: String,
}

pub struct ActorResolver {
    agents: Vec<AgentMatcher>,
    ides: Vec<IdeMatcher>,
    mcp: Vec<McpMatcher>,
    static_mcp: Vec<McpServerSpec>,
    /// app bundle path → CFBundleIdentifier, filled by the daemon (reads
    /// Info.plist). Without an entry the bundle's main executable uses its
    /// signing id, and anything else the bundle path.
    pub bundle_ids: HashMap<String, String>,
}

pub fn actor_kind(a: &Actor) -> &'static str {
    match a {
        Actor::IdeExtension { .. } => "ide_extension",
        Actor::ExtensionHost { .. } => "extension_host",
        Actor::AiAgent { .. } => "ai_agent",
        Actor::McpServer { .. } => "mcp_server",
        Actor::App { .. } => "app",
        Actor::Binary { .. } => "binary",
    }
}

pub const ACTOR_KINDS: &[&str] = &[
    "ide_extension",
    "extension_host",
    "ai_agent",
    "mcp_server",
    "app",
    "binary",
];

/// `ms-python.python-2024.1.0-darwin-arm64` → (`ms-python.python`, `2024.1.0-darwin-arm64`).
/// Dirs without a publisher dot (JetBrains plugins: `ideavim`) keep the whole name.
pub fn parse_extension_dir(dir: &str) -> Option<(String, Option<String>)> {
    let dir = dir.trim_end_matches(".jar");
    if dir.is_empty() || dir.starts_with('.') {
        return None;
    }
    let Some(dot) = dir.find('.') else {
        return Some((dir.to_owned(), None));
    };
    let b = dir.as_bytes();
    let split =
        (dot..b.len().saturating_sub(1)).find(|&i| b[i] == b'-' && b[i + 1].is_ascii_digit());
    Some(match split {
        Some(i) => (dir[..i].to_owned(), Some(dir[i + 1..].to_owned())),
        None => (dir.to_owned(), None),
    })
}

/// Bundle suffixes that identify an app-like thing. Chrome runs updates from
/// `…/code_sign_clone/…/Google Chrome.app.bundle/`; system extensions live in
/// `/Library/SystemExtensions/<uuid>/x.systemextension/`.
const BUNDLE_MARKERS: &[&str] = &[".app/", ".app.bundle/", ".systemextension/"];

/// Outermost bundle path containing `exe`, if any.
pub fn app_bundle_path(exe: &str) -> Option<&str> {
    BUNDLE_MARKERS
        .iter()
        .filter_map(|m| exe.find(m).map(|i| &exe[..i + m.len() - 1]))
        .min_by_key(|p| p.len())
}

/// Tokens too generic to identify an MCP server on their own.
const MCP_STOPWORDS: &[&str] = &[
    "run", "exec", "x", "dlx", "start", "serve", "stdio", "tool", "node", "python", "python3",
    "uv", "uvx", "npx", "bunx", "bun", "docker", "deno", "pnpm", "yarn", "npm",
];

/// The most distinctive token of an MCP launch command, or None (remote
/// servers, or nothing specific enough to match safely).
fn mcp_needle(s: &McpServerSpec) -> Option<String> {
    if s.command.contains("://") {
        return None;
    }
    let distinctive =
        |a: &&String| !a.starts_with('-') && a.len() >= 3 && !MCP_STOPWORDS.contains(&a.as_str());
    s.args
        .iter()
        .find(distinctive)
        .or_else(|| Some(&s.command).filter(distinctive))
        .cloned()
}

/// Substring an ancestor's exe/argv must contain for an MCP match by `client`.
fn client_hint(client: &str) -> String {
    match client {
        "vscode" => "visual studio code".into(),
        c => c.split('-').next().unwrap_or(c).to_ascii_lowercase(),
    }
}

impl ActorResolver {
    pub fn new(cfg: &ActorsConfig) -> Result<Self> {
        let agents = cfg
            .ai_agents
            .iter()
            .map(|a| {
                Ok(AgentMatcher {
                    name: a.name.clone(),
                    exe: (!a.exe_glob.is_empty())
                        .then(|| GlobSet::new(&a.exe_glob))
                        .transpose()?,
                    args: a.args_regex.as_deref().map(Regex::new).transpose()?,
                })
            })
            .collect::<Result<_>>()
            .context("actors.yaml ai_agents")?;
        let ides = cfg
            .ides
            .iter()
            .map(|i| {
                let markers = i
                    .extension_dirs
                    .iter()
                    .map(|d| {
                        let rel = d.trim_start_matches('~').trim_end_matches('/');
                        let re = regex::escape(rel).replace(r"\*", "[^/]+");
                        Regex::new(&format!("(?i){re}/([^/]+)"))
                    })
                    .collect::<Result<_, _>>()?;
                Ok(IdeMatcher {
                    name: i.name.clone(),
                    host: (!i.extension_host_exe_glob.is_empty())
                        .then(|| GlobSet::new(&i.extension_host_exe_glob))
                        .transpose()?,
                    markers,
                })
            })
            .collect::<Result<_>>()
            .context("actors.yaml ides")?;
        let mut r = Self {
            agents,
            ides,
            mcp: vec![],
            static_mcp: cfg.mcp_servers.clone(),
            bundle_ids: HashMap::new(),
        };
        r.set_dynamic_mcp(&[]);
        Ok(r)
    }

    /// Replace the MCP servers discovered by the inventory sensor (the static
    /// ones from actors.yaml are always kept).
    pub fn set_dynamic_mcp(&mut self, specs: &[McpServerSpec]) {
        self.mcp = self
            .static_mcp
            .iter()
            .chain(specs)
            .filter_map(|s| {
                Some(McpMatcher {
                    client: s.client.clone(),
                    name: s.name.clone(),
                    needle: mcp_needle(s)?,
                })
            })
            .collect();
    }

    pub fn mcp_count(&self) -> usize {
        self.mcp.len()
    }

    fn extension_of(&self, p: &ProcessInfo) -> Option<Actor> {
        let hay = p.exe.iter().chain(p.cwd.iter()).chain(p.args.iter());
        for s in hay {
            for ide in &self.ides {
                for m in &ide.markers {
                    if let Some(c) = m.captures(s) {
                        if let Some((id, version)) = parse_extension_dir(&c[1]) {
                            return Some(Actor::IdeExtension {
                                ide: ide.name.clone(),
                                extension_id: id,
                                version,
                            });
                        }
                    }
                }
            }
        }
        None
    }

    fn mcp_of(&self, p: &ProcessInfo) -> Option<&McpMatcher> {
        let exe = p.exe.as_deref().unwrap_or("");
        self.mcp
            .iter()
            .find(|m| exe.ends_with(&m.needle) || p.args.iter().any(|a| a.contains(&m.needle)))
    }

    /// The specific actor this one process is, if any (not counting Binary).
    /// MCP matches are checked separately in `resolve`, which needs ancestry.
    pub fn classify(&self, p: &ProcessInfo) -> Option<(Actor, Confidence)> {
        let exe = p.exe.as_deref().unwrap_or("");
        if let Some(a) = self.extension_of(p) {
            return Some((a, Confidence::High));
        }
        for ide in &self.ides {
            if ide.host.as_ref().is_some_and(|g| g.is_match(exe)) {
                // TODO: medium/low-confidence pinning (ARCHITECTURE §5.3).
                return Some((
                    Actor::ExtensionHost {
                        ide: ide.name.clone(),
                        candidates: vec![],
                    },
                    Confidence::None,
                ));
            }
        }
        for a in &self.agents {
            let by_exe = a.exe.as_ref().is_some_and(|g| g.is_match(exe));
            let by_args = a
                .args
                .as_ref()
                .is_some_and(|r| p.args.iter().take(3).any(|x| r.is_match(x)));
            if by_exe || by_args {
                return Some((
                    Actor::AiAgent {
                        name: a.name.clone(),
                    },
                    Confidence::High,
                ));
            }
        }
        // An ".app" inside a framework (Homebrew/python.org Python relaunches
        // itself as `…/Python.framework/…/Resources/Python.app`) is a runtime's
        // internal helper, not an app anyone installed: keep walking up the
        // chain to whoever started it.
        if let Some(app) = app_bundle_path(exe).filter(|a| !a.contains(".framework/")) {
            let main_exe = exe.starts_with(&format!("{app}/Contents/MacOS/"));
            let bundle_id = self
                .bundle_ids
                .get(app)
                .cloned()
                .or_else(|| p.signing_id.clone().filter(|_| main_exe))
                .unwrap_or_else(|| app.to_owned());
            return Some((
                Actor::App {
                    bundle_id,
                    team_id: p.team_id.clone(),
                },
                Confidence::High,
            ));
        }
        None
    }

    fn binary(p: &ProcessInfo) -> Actor {
        Actor::Binary {
            exe: p.exe.clone().unwrap_or_else(|| format!("pid:{}", p.pid)),
            signing_id: p.signing_id.clone(),
        }
    }

    pub fn resolve(&self, table: &ProcessTable, pid: i32) -> Option<Attribution> {
        self.resolve_with_owner(table, pid).map(|(a, _)| a)
    }

    /// Like [`resolve`](Self::resolve), also returning the pid of the process
    /// that *is* the actor (e.g. the claude process for a `curl` it spawned).
    /// Two instances of the same app are one identity but separate trees.
    pub fn resolve_with_owner(&self, table: &ProcessTable, pid: i32) -> Option<(Attribution, i32)> {
        let (procs, truncated) = table.ancestry(pid);
        let first = procs.first()?;
        let classified: Vec<Option<(Actor, Confidence)>> = procs
            .iter()
            .enumerate()
            .map(|(i, p)| {
                // An MCP match only counts if its client launched it: some
                // ancestor's exe/argv names the client (claude, codex, cursor…).
                if let Some(m) = self.mcp_of(p) {
                    let hint = client_hint(&m.client);
                    let launched_by_client = procs[i + 1..].iter().any(|a| {
                        a.exe
                            .iter()
                            .chain(a.args.iter().take(3))
                            .any(|s| s.to_ascii_lowercase().contains(&hint))
                    });
                    if launched_by_client {
                        return Some((
                            Actor::McpServer {
                                client: m.client.clone(),
                                name: m.name.clone(),
                            },
                            Confidence::High,
                        ));
                    }
                }
                self.classify(p)
            })
            .collect();
        let chain = procs
            .iter()
            .zip(&classified)
            .map(|(p, c)| {
                c.as_ref()
                    .map_or_else(|| Self::binary(p), |(a, _)| a.clone())
            })
            .collect();
        let owner = classified
            .iter()
            .position(Option::is_some)
            .map_or(first.pid, |i| procs[i].pid);
        let (actor, confidence) = match classified.into_iter().flatten().next() {
            Some(hit) => hit,
            // Nothing specific found. If the walk was cut short, an unseen
            // ancestor might have been an agent or extension: say so.
            None => (
                Self::binary(first),
                if truncated {
                    Confidence::Low
                } else {
                    Confidence::High
                },
            ),
        };
        Some((
            Attribution {
                actor,
                confidence,
                chain,
            },
            owner,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lk_schema::{Source, SCHEMA_VERSION};

    const ACTORS: &str = r#"
ai_agents:
  - name: claude-code
    exe_glob: ["**/claude/versions/*"]
    args_regex: '(^|/)claude$|@anthropic-ai/claude-code'
ides:
  - name: vscode
    extension_host_exe_glob: ["**/Code Helper (Plugin).app/Contents/MacOS/*"]
    extension_dirs: ["~/.vscode/extensions"]
"#;

    fn pref(pid: i32, ppid: i32, exe: &str, args: &[&str]) -> ProcessRef {
        ProcessRef {
            pid,
            ppid: Some(ppid),
            exe: Some(exe.into()),
            args: args.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn ev(process: ProcessRef, kind: EventKind) -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts: 0,
            source: Source::Replay,
            process,
            kind,
            attribution: None,
        }
    }

    fn resolver() -> ActorResolver {
        ActorResolver::new(&ActorsConfig::from_yaml(ACTORS).unwrap()).unwrap()
    }

    #[test]
    fn agent_descendant_attributes_to_agent() {
        let mut t = ProcessTable::new();
        t.upsert(
            &pref(500, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &[]),
            0,
        );
        t.upsert(&pref(600, 500, "/bin/zsh", &["-zsh"]), 0);
        t.upsert(
            &pref(
                700,
                600,
                "/opt/homebrew/bin/node",
                &["node", "/opt/homebrew/bin/claude"],
            ),
            0,
        );
        // claude forks + execs curl
        t.observe(&ev(
            pref(700, 600, "/opt/homebrew/bin/node", &[]),
            EventKind::ProcessFork { child_pid: 710 },
        ));
        t.observe(&ev(
            pref(710, 700, "/opt/homebrew/bin/node", &[]),
            EventKind::ProcessExec {
                child: pref(710, 700, "/usr/bin/curl", &["curl", "https://x"]),
                dyld_env: vec![],
            },
        ));
        let a = resolver().resolve(&t, 710).unwrap();
        assert_eq!(
            a.actor,
            Actor::AiAgent {
                name: "claude-code".into()
            }
        );
        assert_eq!(a.chain.len(), 4);
        assert!(matches!(&a.chain[0], Actor::Binary { exe, .. } if exe == "/usr/bin/curl"));
        assert!(
            matches!(&a.chain[3], Actor::App { bundle_id, .. } if bundle_id == "/Applications/iTerm.app")
        );
        // the node process keeps its args across the fork-less upsert
        assert_eq!(t.get(700).unwrap().args.len(), 2);
    }

    #[test]
    fn extension_child_is_high_confidence() {
        let mut t = ProcessTable::new();
        let host = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)";
        t.upsert(&pref(800, 1, host, &[]), 0);
        t.upsert(
            &pref(
                810,
                800,
                "/Users/dev/.vscode/extensions/evil.theme-1.0.3/bin/helper",
                &[],
            ),
            0,
        );
        let r = resolver();
        let a = r.resolve(&t, 810).unwrap();
        assert_eq!(
            a.actor,
            Actor::IdeExtension {
                ide: "vscode".into(),
                extension_id: "evil.theme".into(),
                version: Some("1.0.3".into())
            }
        );
        assert_eq!(a.confidence, Confidence::High);
        let h = r.resolve(&t, 800).unwrap();
        assert!(matches!(h.actor, Actor::ExtensionHost { .. }));
        assert_eq!(h.confidence, Confidence::None);
    }

    #[test]
    fn truncated_chain_lowers_binary_confidence() {
        let mut t = ProcessTable::new();
        t.upsert(&pref(900, 444, "/usr/bin/python3", &[]), 0); // 444 never seen
        let a = resolver().resolve(&t, 900).unwrap();
        assert!(matches!(a.actor, Actor::Binary { .. }));
        assert_eq!(a.confidence, Confidence::Low);
    }

    #[test]
    fn responsible_pid_bridges_launchd() {
        let mut t = ProcessTable::new();
        t.upsert(
            &pref(
                700,
                600,
                "/opt/homebrew/bin/node",
                &["node", "/opt/homebrew/bin/claude"],
            ),
            0,
        );
        let mut xpc = pref(950, 1, "/usr/libexec/some-helper", &[]);
        xpc.responsible_pid = Some(700);
        t.upsert(&xpc, 0);
        let a = resolver().resolve(&t, 950).unwrap();
        assert_eq!(
            a.actor,
            Actor::AiAgent {
                name: "claude-code".into()
            }
        );
    }

    #[test]
    fn pid_reuse_replaces_entry() {
        let mut t = ProcessTable::new();
        let mut a = pref(5, 1, "/bin/old", &["old"]);
        a.pidversion = Some(1);
        t.upsert(&a, 0);
        let mut b = pref(5, 1, "/bin/new", &[]);
        b.pidversion = Some(2);
        t.upsert(&b, 0);
        assert!(t.get(5).unwrap().args.is_empty());
    }

    #[test]
    fn gc_keeps_recent_exits() {
        let mut t = ProcessTable::new();
        t.upsert(&pref(5, 1, "/bin/x", &[]), 0);
        t.observe_after(&Event {
            ts: 1000,
            ..ev(
                pref(5, 1, "/bin/x", &[]),
                EventKind::ProcessExit { status: None },
            )
        });
        t.gc(1500, 1000);
        assert!(t.get(5).is_some());
        t.gc(2500, 1000);
        assert!(t.get(5).is_none());
    }

    #[test]
    fn parses_extension_dirs() {
        assert_eq!(
            parse_extension_dir("ms-python.python-2024.1.0-darwin-arm64"),
            Some((
                "ms-python.python".into(),
                Some("2024.1.0-darwin-arm64".into())
            ))
        );
        assert_eq!(
            parse_extension_dir("a-b.c-d-1.2"),
            Some(("a-b.c-d".into(), Some("1.2".into())))
        );
        assert_eq!(
            parse_extension_dir("extensions.json"),
            Some(("extensions.json".into(), None))
        );
        assert_eq!(
            parse_extension_dir("ideavim"),
            Some(("ideavim".into(), None))
        );
        assert_eq!(parse_extension_dir(".obsolete"), None);
    }

    #[test]
    fn python_framework_relaunch_is_credited_to_who_ran_it() {
        let r = resolver();
        let mut t = ProcessTable::new();
        // Claude Code runs python3, which relaunches itself as Python.app
        t.upsert(
            &pref(
                10,
                1,
                "/opt/homebrew/bin/node",
                &["node", "/opt/homebrew/bin/claude"],
            ),
            0,
        );
        t.upsert(
            &pref(
                20,
                10,
                "/opt/homebrew/opt/python@3.14/bin/python3.14",
                &["python3", "x.py"],
            ),
            0,
        );
        t.upsert(
            &pref(20, 10, "/opt/homebrew/Cellar/python@3.14/3.14.0/Frameworks/Python.framework/Versions/3.14/Resources/Python.app/Contents/MacOS/Python", &["python3", "x.py"]),
            0,
        );
        let a = r.resolve(&t, 20).unwrap();
        assert_eq!(a.actor.key(), "agent:claude-code", "{:?}", a.chain);
        // a real app's helper still belongs to the app
        assert_eq!(
            app_bundle_path("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"),
            Some("/Applications/Google Chrome.app")
        );
    }

    #[test]
    fn bundles_use_signing_identity() {
        assert_eq!(
            app_bundle_path("/private/var/folders/x/X/com.google.Chrome.code_sign_clone/code_sign_clone.6ID5U3/Google Chrome.app.bundle/Contents/MacOS/Google Chrome"),
            Some("/private/var/folders/x/X/com.google.Chrome.code_sign_clone/code_sign_clone.6ID5U3/Google Chrome.app.bundle")
        );
        assert_eq!(
            app_bundle_path("/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"),
            Some("/Applications/Cursor.app")
        );
        let mut t = ProcessTable::new();
        let mut chrome = pref(
            1,
            0,
            "/private/var/folders/x/X/com.google.Chrome.code_sign_clone/code_sign_clone.6ID5U3/Google Chrome.app.bundle/Contents/MacOS/Google Chrome",
            &[],
        );
        chrome.signing_id = Some("com.google.Chrome".into());
        t.upsert(&chrome, 0);
        let mut ts = pref(2, 0, "/Library/SystemExtensions/B331/io.tailscale.ipn.macsys.network-extension.systemextension/Contents/MacOS/io.tailscale.ipn.macsys.network-extension", &[]);
        ts.signing_id = Some("io.tailscale.ipn.macsys.network-extension".into());
        t.upsert(&ts, 0);
        let r = resolver();
        assert_eq!(
            r.resolve(&t, 1).unwrap().actor.key(),
            "app:com.google.Chrome"
        );
        assert_eq!(
            r.resolve(&t, 2).unwrap().actor.key(),
            "app:io.tailscale.ipn.macsys.network-extension"
        );
    }

    #[test]
    fn jetbrains_plugin_child() {
        let cfg = ActorsConfig::from_yaml(
            r#"ides: [{name: jetbrains, extension_dirs: ["~/Library/Application Support/JetBrains/*/plugins"]}]"#,
        )
        .unwrap();
        let r = ActorResolver::new(&cfg).unwrap();
        let mut t = ProcessTable::new();
        t.upsert(
            &pref(
                1,
                0,
                "/Applications/PyCharm.app/Contents/MacOS/pycharm",
                &[],
            ),
            0,
        );
        t.upsert(&pref(2, 1, "/Users/dev/Library/Application Support/JetBrains/PyCharm2026.2/plugins/sketchy/bin/agent", &[]), 0);
        assert_eq!(
            r.resolve(&t, 2).unwrap().actor.key(),
            "ext:jetbrains:sketchy"
        );
    }

    #[test]
    fn mcp_server_needs_its_client_as_ancestor() {
        let mut r = resolver();
        r.set_dynamic_mcp(&[
            McpServerSpec {
                client: "claude-code".into(),
                name: "fs".into(),
                command: "npx".into(),
                args: vec![
                    "-y".into(),
                    "@modelcontextprotocol/server-filesystem".into(),
                ],
            },
            McpServerSpec {
                client: "codex".into(),
                name: "figma".into(),
                command: "https://mcp.figma.com/mcp".into(),
                args: vec![],
            },
            McpServerSpec {
                client: "codex".into(),
                name: "dk".into(),
                command: "docker".into(),
                args: vec![
                    "run".into(),
                    "-i".into(),
                    "--rm".into(),
                    "mcp/github".into(),
                ],
            },
        ]);
        assert_eq!(r.mcp_count(), 2, "remote servers have nothing to match");
        let mut t = ProcessTable::new();
        t.upsert(
            &pref(
                700,
                1,
                "/opt/homebrew/bin/node",
                &["node", "/opt/homebrew/bin/claude"],
            ),
            0,
        );
        t.upsert(
            &pref(
                710,
                700,
                "/opt/homebrew/bin/node",
                &[
                    "node",
                    "/opt/homebrew/bin/npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                ],
            ),
            0,
        );
        t.upsert(&pref(720, 710, "/bin/cat", &["cat", "/etc/hosts"]), 0);
        assert_eq!(
            r.resolve(&t, 720).unwrap().actor.key(),
            "mcp:claude-code:fs"
        );
        // the same command typed in a plain shell is not that MCP server
        t.upsert(&pref(800, 1, "/bin/zsh", &["-zsh"]), 0);
        t.upsert(
            &pref(
                810,
                800,
                "/opt/homebrew/bin/node",
                &[
                    "node",
                    "/opt/homebrew/bin/npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                ],
            ),
            0,
        );
        assert_eq!(
            r.resolve(&t, 810).unwrap().actor.key(),
            "bin:/opt/homebrew/bin/node"
        );
    }
}
