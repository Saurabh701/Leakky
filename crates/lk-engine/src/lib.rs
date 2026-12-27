//! Leakky engine: pre-filter → attribution → rules / baselines / correlator
//! → scoring. Pure (no I/O): feed it [`Event`]s, get findings back. This is
//! what makes `leakky replay` deterministic. See ARCHITECTURE §3 and §5–6.

#![forbid(unsafe_code)]

pub mod attribution;
pub mod baseline;
pub mod correlator;
pub mod glob;
pub mod rules;
pub mod score;

use attribution::{subject_pid, ActorResolver, ProcessTable};
use baseline::{endpoint_key, Baselines, Feature};
use correlator::{Correlator, CorrelatorConfig};
use lk_schema::{Actor, Event, EventKind, Finding, Severity, TsMs};
use rules::{fallback_actor, MatchInput, RuleSet};
use score::RiskScores;

/// Every `EventKind` serde tag, for validating rule `kind:` fields.
pub const KIND_NAMES: &[&str] = &[
    "process_exec",
    "process_fork",
    "process_exit",
    "file_open",
    "file_write",
    "file_rename",
    "file_unlink",
    "file_create",
    "net_connection",
    "net_bytes",
    "tcc_modify",
    "persistence_added",
    "persistence_removed",
    "process_access",
    "privilege_escalation",
    "local_ipc",
    "malware_detected",
    "code_signature_invalidated",
    "screen_sharing",
    "inventory_changed",
    "sensor_health",
    "hostname_seen",
];

/// A program opened a decoy: a fake secret nothing has a reason to open.
pub const DECOY_RULE: &str = "LK-DECOY-001";

/// How a decoy's path is compared. The usual Mac volume ignores case, and the
/// same file can be named through the data volume's own mount point.
fn decoy_key(path: &str) -> String {
    path.strip_prefix("/System/Volumes/Data")
        .filter(|p| p.starts_with('/'))
        .unwrap_or(path)
        .to_lowercase()
}

/// Web browsers: a browser's bundle id *and* the developer that signed it.
/// A bundle id alone is just a line in Info.plist that any app can copy, and
/// a developer ID alone covers all of that vendor's apps (VS Code, Office,
/// Drive...), so both must match. Safari has no developer ID; it must be an
/// Apple platform binary.
pub fn is_browser(a: &Actor, platform_binary: bool) -> bool {
    const BROWSERS: &[(&str, Option<&str>)] = &[
        ("com.apple.Safari", None),
        ("com.google.Chrome", Some("EQHXZ8M8AV")),
        ("com.brave.Browser", Some("KL8N8XSYF4")),
        ("com.microsoft.edgemac", Some("UBF8T346G9")),
        ("org.mozilla.firefox", Some("43AQ936H96")),
        ("company.thebrowser.Browser", Some("S6N382Y83G")),
        ("com.vivaldi.Vivaldi", Some("4XF3XNRN6Y")),
        ("com.operasoftware.Opera", Some("A2P9LX4JPN")),
    ];
    let Actor::App { bundle_id, team_id } = a else {
        return false;
    };
    BROWSERS.iter().any(|(b, team)| {
        let id_ok = bundle_id == b
            || bundle_id
                .strip_prefix(b)
                .is_some_and(|rest| rest.starts_with('.'));
        id_ok
            && match team {
                Some(t) => team_id.as_deref() == Some(t),
                None => team_id.is_none() && platform_binary,
            }
    })
}

/// Kinds that are always kept even when no rule names them: the process
/// tree, network (baselines + correlator) and state changes.
const ALWAYS_KEEP: &[&str] = &[
    "process_exec",
    "process_fork",
    "process_exit",
    "net_connection",
    "net_bytes",
    "tcc_modify",
    "persistence_added",
    "persistence_removed",
    "malware_detected",
    "code_signature_invalidated",
    "screen_sharing",
    "inventory_changed",
    "sensor_health",
];

pub fn kind_name(k: &EventKind) -> &'static str {
    match k {
        EventKind::ProcessExec { .. } => "process_exec",
        EventKind::ProcessFork { .. } => "process_fork",
        EventKind::ProcessExit { .. } => "process_exit",
        EventKind::FileOpen { .. } => "file_open",
        EventKind::FileWrite { .. } => "file_write",
        EventKind::FileRename { .. } => "file_rename",
        EventKind::FileUnlink { .. } => "file_unlink",
        EventKind::FileCreate { .. } => "file_create",
        EventKind::NetConnection { .. } => "net_connection",
        EventKind::NetBytes { .. } => "net_bytes",
        EventKind::TccModify { .. } => "tcc_modify",
        EventKind::PersistenceAdded { .. } => "persistence_added",
        EventKind::PersistenceRemoved { .. } => "persistence_removed",
        EventKind::ProcessAccess { .. } => "process_access",
        EventKind::PrivilegeEscalation { .. } => "privilege_escalation",
        EventKind::LocalIpc { .. } => "local_ipc",
        EventKind::MalwareDetected { .. } => "malware_detected",
        EventKind::CodeSignatureInvalidated => "code_signature_invalidated",
        EventKind::ScreenSharing { .. } => "screen_sharing",
        EventKind::InventoryChanged { .. } => "inventory_changed",
        EventKind::SensorHealth { .. } => "sensor_health",
        EventKind::HostnameSeen { .. } => "hostname_seen",
    }
}

/// One-line human description of an event (used in finding details).
pub fn describe(ev: &Event) -> String {
    let who = ev
        .process
        .exe
        .as_deref()
        .map_or("?", |e| e.rsplit('/').next().unwrap_or(e));
    let pid = ev.process.pid;
    match &ev.kind {
        EventKind::ProcessExec { child, .. } => {
            let exe = child.exe.as_deref().unwrap_or("?");
            if child.args.is_empty() {
                format!("exec {exe} [pid {pid}]")
            } else {
                format!("exec {} [pid {pid}]", child.args.join(" "))
            }
        }
        EventKind::ProcessFork { child_pid } => format!("{who}[{pid}] fork → {child_pid}"),
        EventKind::ProcessExit { status } => match status {
            Some(code) => format!("{who}[{pid}] exit {code}"),
            None => format!("{who}[{pid}] exit"),
        },
        EventKind::FileOpen { path, access } => format!("{who}[{pid}] open({access:?}) {path}"),
        EventKind::FileWrite { path } => format!("{who}[{pid}] write {path}"),
        EventKind::FileRename { from, to } => format!("{who}[{pid}] rename {from} → {to}"),
        EventKind::FileUnlink { path } => format!("{who}[{pid}] unlink {path}"),
        EventKind::FileCreate { path } => format!("{who}[{pid}] create {path}"),
        EventKind::NetConnection {
            remote,
            remote_host,
            ..
        } => match remote_host {
            Some(h) => format!("{who}[{pid}] connect {h} ({remote})"),
            None => format!("{who}[{pid}] connect {remote}"),
        },
        EventKind::NetBytes {
            bytes_out,
            bytes_in,
            ..
        } => format!("{who}[{pid}] sent {bytes_out} B, received {bytes_in} B"),
        EventKind::TccModify {
            service,
            client,
            granted,
        } => {
            format!(
                "TCC {service} {} for {client}",
                if *granted { "granted" } else { "revoked" }
            )
        }
        EventKind::PersistenceAdded { item } => format!(
            "persistence added: {} {}",
            item.item_type,
            item.path
                .as_deref()
                .or(item.program.as_deref())
                .or(item.label.as_deref())
                .unwrap_or("?")
        ),
        EventKind::PersistenceRemoved { item } => {
            format!(
                "persistence removed: {} {}",
                item.item_type,
                item.path.as_deref().unwrap_or("?")
            )
        }
        EventKind::ProcessAccess { target_pid, access } => {
            format!("{who}[{pid}] {access} on pid {target_pid}")
        }
        EventKind::PrivilegeEscalation {
            method,
            target_user,
            success,
        } => {
            format!(
                "{who}[{pid}] {method} → {} (success: {success:?})",
                target_user.as_deref().unwrap_or("?")
            )
        }
        EventKind::LocalIpc {
            kind,
            path_or_service,
        } => format!("{who}[{pid}] {kind} {path_or_service}"),
        EventKind::MalwareDetected { name, path } => {
            format!("XProtect: {name} {}", path.as_deref().unwrap_or(""))
        }
        EventKind::InventoryChanged { item, change } => {
            format!("{change:?} {} {} {}", item.item_type, item.host, item.id)
        }
        EventKind::HostnameSeen { ip, host, via } => format!("{ip} is {host} (from {via})"),
        EventKind::SensorHealth {
            sensor,
            status,
            detail,
        } => {
            format!(
                "sensor {sensor:?} {status} {}",
                detail.as_deref().unwrap_or("")
            )
        }
        EventKind::CodeSignatureInvalidated => {
            format!("{who}[{pid}] code signature invalidated")
        }
        EventKind::ScreenSharing {
            source,
            viewer,
            success,
            ..
        } => format!(
            "screen sharing attached from {} (viewer {}, success {success:?})",
            source.as_deref().unwrap_or("?"),
            viewer.as_deref().unwrap_or("?")
        ),
    }
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub learning_window_ms: i64,
    pub correlation: CorrelatorConfig,
    /// How long exited processes stay in the table for late events.
    pub process_grace_ms: i64,
    /// File, local-IPC and process-access events by executables under these
    /// prefixes are dropped early (Apple daemons and process tools; the
    /// `open`/`xpc_connect`/`get_task_read` firehose).
    pub drop_file_events_from: Vec<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            learning_window_ms: 7 * baseline::DAY_MS,
            correlation: CorrelatorConfig::default(),
            process_grace_ms: 10 * 60 * 1000,
            // /bin/ps, top and lsof read every process's task info on each
            // run (DataGrip polls ps: ~500 events in 8 min live). SIP keeps
            // these binaries from being replaced.
            drop_file_events_from: [
                "/System/",
                "/usr/libexec/",
                "/usr/sbin/",
                "/bin/ps",
                "/usr/bin/top",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug)]
pub struct Processed {
    /// The event, with `attribution` filled in when it was kept.
    pub event: Event,
    pub findings: Vec<Finding>,
    /// False when the pre-filter dropped it (still used for the process tree).
    pub keep: bool,
}

pub struct Engine {
    pub cfg: EngineConfig,
    pub table: ProcessTable,
    pub resolver: ActorResolver,
    pub rules: RuleSet,
    pub baselines: Baselines,
    pub correlator: Correlator,
    pub scores: RiskScores,
    last_gc: TsMs,
    /// MCP servers reported by the inventory sensor, keyed by (client, name, config path).
    mcp: std::collections::BTreeMap<(String, String, String), attribution::McpServerSpec>,
    /// Paths of the user's decoys, as [`decoy_key`]s.
    decoys: std::collections::HashSet<String>,
    /// The `leakky` program itself, whose `decoys` commands may open them.
    own_exe: Option<String>,
}

impl Engine {
    pub fn new(cfg: EngineConfig, rules: RuleSet, resolver: ActorResolver) -> Self {
        Self {
            table: ProcessTable::new(),
            baselines: Baselines::new(cfg.learning_window_ms),
            correlator: Correlator::new(cfg.correlation.clone()),
            scores: RiskScores::default(),
            resolver,
            rules,
            cfg,
            last_gc: 0,
            mcp: Default::default(),
            decoys: Default::default(),
            own_exe: None,
        }
    }

    /// Replace the list of decoys. `own_exe` is Leakky's own program: its
    /// `decoys` commands open decoys and change the list in Leakky's data
    /// folder, which isn't worth an alert.
    pub fn set_decoys<S: AsRef<str>>(
        &mut self,
        paths: impl IntoIterator<Item = S>,
        own_exe: Option<String>,
    ) {
        self.decoys = paths.into_iter().map(|p| decoy_key(p.as_ref())).collect();
        self.own_exe = own_exe;
    }

    /// Which decoy this event opens, if it opens one.
    pub fn decoy_opened(&self, ev: &Event) -> Option<String> {
        let EventKind::FileOpen { path, .. } = &ev.kind else {
            return None;
        };
        if self.decoys.is_empty() {
            return None;
        }
        Some(decoy_key(path)).filter(|k| self.decoys.contains(k))
    }

    fn opens_decoy(&self, ev: &Event) -> bool {
        self.decoy_opened(ev).is_some()
    }

    /// `leakky decoys …` itself: by program and command, so running another
    /// Leakky command on a decoy still counts.
    fn is_own(&self, ev: &Event) -> bool {
        let p = self.table.get(ev.process.pid);
        let exe = p
            .and_then(|p| p.exe.as_deref())
            .or(ev.process.exe.as_deref());
        let args = p.map_or(&ev.process.args, |p| &p.args);
        self.own_exe.is_some()
            && exe == self.own_exe.as_deref()
            && args.get(1).is_some_and(|a| a == "decoys")
    }

    /// Does this finding involve a decoy? Its details then stay out of logs.
    pub fn about_decoy(&self, f: &Finding) -> bool {
        f.rule_id == DECOY_RULE || f.steps.iter().any(|e| self.opens_decoy(e))
    }

    /// Keep the resolver's MCP list in sync with the inventory sensor.
    fn track_inventory(&mut self, ev: &Event) {
        let EventKind::InventoryChanged { item, change } = &ev.kind else {
            return;
        };
        if item.item_type != "mcp_server" {
            return;
        }
        let k = (
            item.host.clone(),
            item.id.clone(),
            item.path.clone().unwrap_or_default(),
        );
        match (change, &item.command) {
            (lk_schema::Change::Removed, _) | (_, None) => {
                self.mcp.remove(&k);
            }
            (_, Some(cmd)) => {
                self.mcp.insert(
                    k,
                    attribution::McpServerSpec {
                        client: item.host.clone(),
                        name: item.id.clone(),
                        command: cmd.clone(),
                        args: item.args.clone(),
                    },
                );
            }
        }
        let specs: Vec<_> = self.mcp.values().cloned().collect();
        self.resolver.set_dynamic_mcp(&specs);
    }

    /// Pre-filter (ARCHITECTURE §4.1).
    /// - Lifecycle, network and state-change kinds are always kept (dropping
    ///   tcc_modify from a /System daemon would blind us to T5).
    /// - Other kinds are kept only if some enabled rule could match them.
    /// - File and local-IPC events from Apple daemons are dropped, and the
    ///   rest only if a rule's path glob could match or it's a decoy.
    fn wanted(&self, ev: &Event) -> bool {
        let kind = kind_name(&ev.kind);
        if ALWAYS_KEEP.contains(&kind) {
            return true;
        }
        if kind.starts_with("file_") && self.is_own(ev) {
            return false;
        }
        let decoy = self.opens_decoy(ev);
        if !decoy && !self.rules.kind_of_interest(kind) {
            return false;
        }
        let paths = rules::event_paths(&ev.kind);
        if !(kind.starts_with("file_") || kind == "local_ipc" || kind == "process_access") {
            return true;
        }
        let exe = self
            .table
            .get(ev.process.pid)
            .and_then(|p| p.exe.as_deref())
            .or(ev.process.exe.as_deref());
        if exe.is_some_and(|e| {
            self.cfg
                .drop_file_events_from
                .iter()
                .any(|p| e.starts_with(p.as_str()))
        }) {
            return false;
        }
        decoy
            || kind == "process_access"
            || paths.iter().any(|p| self.rules.path_of_interest(kind, p))
    }

    pub fn process(&mut self, mut ev: Event) -> Processed {
        if ev.ts - self.last_gc > 60_000 {
            self.table.gc(ev.ts, self.cfg.process_grace_ms);
            self.last_gc = ev.ts;
        }
        self.table.observe(&ev);
        self.track_inventory(&ev);
        if !self.wanted(&ev) {
            self.table.observe_after(&ev);
            return Processed {
                event: ev,
                findings: vec![],
                keep: false,
            };
        }

        let pid = subject_pid(&ev);
        // Sensors that only know a pid (net) get exe/signing from the table,
        // so stored events and descriptions name the process.
        if let Some(p) = self.table.get(ev.process.pid) {
            if ev.process.exe.is_none() {
                ev.process.exe = p.exe.clone();
                ev.process.ppid = ev.process.ppid.or(p.ppid);
                ev.process.signing_id = ev
                    .process
                    .signing_id
                    .clone()
                    .or_else(|| p.signing_id.clone());
                ev.process.team_id = ev.process.team_id.clone().or_else(|| p.team_id.clone());
            }
        }
        let resolved = self.resolver.resolve_with_owner(&self.table, pid);
        let owner_pid = resolved.as_ref().map_or(pid, |(_, o)| *o);
        let attribution = resolved.map(|(a, _)| a);
        let (actor, confidence) = attribution.as_ref().map_or_else(
            || (fallback_actor(&ev), lk_schema::Confidence::Low),
            |a| (a.actor.clone(), a.confidence),
        );
        let key = actor.key();
        self.baselines.touch(&actor, ev.ts);

        // New-destination learning: keyed by address block (so the stored
        // baseline isn't a list of sites), shown by name. Web browsers are
        // learned too, so a new destination still counts for the multi-step
        // detections (LK-SEQ-001/003), but get no "first connection" note:
        // visiting new sites is what they do, and those notes would add up
        // to a browsing history.
        let browser = is_browser(
            &actor,
            self.table
                .get(owner_pid)
                .and_then(|p| p.is_platform_binary)
                .unwrap_or(false),
        );
        let remote_feature = match &ev.kind {
            EventKind::NetConnection {
                remote,
                remote_host,
                ..
            } => {
                let key = endpoint_key(remote);
                let shown = remote_host.clone().unwrap_or_else(|| key.clone());
                Some(Feature::Remote(key, shown))
            }
            _ => None,
        };
        let remote_is_new = remote_feature
            .as_ref()
            .map(|f| self.baselines.is_new(&key, f));

        let subject = self.table.get(pid);
        let input = MatchInput {
            event: &ev,
            subject,
            attribution: attribution.as_ref(),
            remote_is_new,
        };
        // A decoy says more than any rule about the kind of file it looks
        // like, so it replaces those: one alert for one event.
        let mut findings = if self.opens_decoy(&ev) {
            vec![Finding {
                rule_id: DECOY_RULE.into(),
                title: "A program opened one of your decoys".into(),
                severity: Severity::Critical,
                ts: ev.ts,
                actor: actor.clone(),
                confidence,
                // Not the path: this text also goes to the log.
                detail: format!(
                    "{}[{pid}] opened a decoy",
                    ev.process.exe.as_deref().unwrap_or("a program")
                ),
                // Arms "read a secret, then uploaded it" (LK-SEQ-001).
                tags: vec!["decoy".into(), "credential-access".into()],
                event_ids: vec![],
                steps: vec![],
            }]
        } else {
            self.rules.evaluate(&input)
        };
        let (subject_exe, subject_args) = {
            let s = input.subject();
            (s.exe.map(str::to_owned), s.args.to_vec())
        };

        // Baseline features.
        let mut features: Vec<Feature> = remote_feature.into_iter().collect();
        if let EventKind::ProcessExec { .. } = ev.kind {
            if let Some(exe) = &subject_exe {
                features.push(Feature::Child(
                    exe.rsplit('/').next().unwrap_or(exe).to_owned(),
                ));
            }
        }
        for f in &findings {
            if f.tags.iter().any(|t| t == "credential-access") {
                features.push(Feature::PathClass(f.rule_id.clone()));
            }
        }
        let mut extra = vec![];
        for f in features {
            // Learn quietly: a rule already reported the sensitive read, and
            // a browser's new sites aren't worth a note.
            let quiet =
                matches!(f, Feature::PathClass(_)) || (browser && matches!(f, Feature::Remote(..)));
            if let Some(n) = self.baselines.observe(&actor, confidence, f, ev.ts) {
                if !quiet {
                    extra.push(n);
                }
            }
        }

        let scope = format!("{key}#{owner_pid}");
        let seq = self.correlator.observe_scoped(
            &scope,
            &ev,
            attribution.as_ref(),
            &actor,
            confidence,
            &findings,
            subject_exe.as_deref(),
            &subject_args,
            remote_is_new,
        );
        findings.extend(extra);
        findings.extend(seq);
        for f in &findings {
            self.scores.add(&f.actor.key(), f.severity, f.ts);
        }

        self.table.observe_after(&ev);
        ev.attribution = attribution;
        Processed {
            event: ev,
            findings,
            keep: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attribution::ActorsConfig;
    use lk_schema::{FileAccess, ProcessRef, Source, SCHEMA_VERSION};

    fn engine() -> Engine {
        let rules = RuleSet::from_sources(&[(
            "t.yaml".into(),
            r#"
- id: CRED
  title: aws creds
  severity: high
  when: {kind: file_open, path_glob: "~/.aws/credentials"}
  tags: [credential-access]
"#
            .into(),
        )])
        .unwrap();
        let resolver = ActorResolver::new(&ActorsConfig::default()).unwrap();
        Engine::new(EngineConfig::default(), rules, resolver)
    }

    fn conn(pid: i32, exe: &str, team: Option<&str>, remote: &str, host: Option<&str>) -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts: 1,
            source: Source::Replay,
            process: ProcessRef {
                pid,
                exe: Some(exe.into()),
                team_id: team.map(Into::into),
                ..Default::default()
            },
            kind: EventKind::NetConnection {
                proto: lk_schema::NetProto::Tcp,
                local: None,
                remote: remote.into(),
                remote_host: host.map(Into::into),
                state: None,
            },
            attribution: None,
        }
    }

    #[test]
    fn destinations_shown_by_name_learned_by_block_browsers_skipped() {
        let mut e = engine();
        let notes = |p: &Processed| {
            p.findings
                .iter()
                .filter(|f| f.rule_id == "LK-BASE-001")
                .map(|f| f.detail.clone())
                .collect::<Vec<_>>()
        };
        // a CLI tool: the note names the site
        let p = e.process(conn(
            7,
            "/usr/bin/curl",
            None,
            "93.184.216.34:443",
            Some("example.com"),
        ));
        assert_eq!(
            notes(&p),
            ["first connection to example.com (still learning what's normal)"]
        );
        // same address block under another name: not "new" again (learned by block)
        let p = e.process(conn(
            7,
            "/usr/bin/curl",
            None,
            "93.184.216.99:443",
            Some("example.org"),
        ));
        assert!(notes(&p).is_empty());
        // without a name the block is shown
        let p = e.process(conn(7, "/usr/bin/curl", None, "203.0.113.5:443", None));
        assert_eq!(
            notes(&p),
            ["first connection to 203.0.113.0/24 (still learning what's normal)"]
        );
        // a browser visiting a new site: no note, but the block is still
        // learned so "new destination" keeps working for LK-SEQ-001/003
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let mut ev = conn(
            9,
            chrome,
            Some("EQHXZ8M8AV"),
            "198.51.100.7:443",
            Some("news.example"),
        );
        ev.process.signing_id = Some("com.google.Chrome".into());
        let p = e.process(ev);
        assert!(
            notes(&p).is_empty(),
            "no notes for browsers: {:?}",
            p.findings
        );
        let browser_key = Actor::App {
            bundle_id: "com.google.Chrome".into(),
            team_id: Some("EQHXZ8M8AV".into()),
        }
        .key();
        assert!(
            !e.baselines.is_new(
                &browser_key,
                &Feature::Remote("198.51.100.0/24".into(), String::new())
            ),
            "browser destinations are still learned"
        );
        // VS Code is signed by the same vendor as Edge but is not a browser
        let code = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron";
        let mut ev = conn(
            11,
            code,
            Some("UBF8T346G9"),
            "198.51.100.7:443",
            Some("marketplace.example"),
        );
        ev.process.signing_id = Some("com.microsoft.VSCode".into());
        assert_eq!(
            notes(&e.process(ev)),
            ["first connection to marketplace.example (still learning what's normal)"]
        );
    }

    #[test]
    fn browsers_need_matching_bundle_and_signer() {
        let app = |b: &str, t: Option<&str>| Actor::App {
            bundle_id: b.into(),
            team_id: t.map(Into::into),
        };
        assert!(is_browser(
            &app("com.google.Chrome", Some("EQHXZ8M8AV")),
            false
        ));
        assert!(is_browser(
            &app("com.google.Chrome.helper", Some("EQHXZ8M8AV")),
            false
        ));
        assert!(is_browser(&app("com.apple.Safari", None), true));
        // copied bundle id, wrong or no signer
        assert!(!is_browser(
            &app("com.google.Chrome", Some("ABCDE12345")),
            false
        ));
        assert!(!is_browser(&app("com.apple.Safari", None), false));
        // same vendor, not a browser
        assert!(!is_browser(
            &app("com.microsoft.VSCode", Some("UBF8T346G9")),
            false
        ));
        assert!(!is_browser(
            &app("com.google.drivefs", Some("EQHXZ8M8AV")),
            false
        ));
        // prefix of a longer, different id
        assert!(!is_browser(
            &app("com.google.ChromeEvil", Some("EQHXZ8M8AV")),
            false
        ));
    }

    fn open(exe: &str, path: &str) -> Event {
        Event {
            v: SCHEMA_VERSION,
            ts: 1,
            source: Source::Replay,
            process: ProcessRef {
                pid: 5,
                exe: Some(exe.into()),
                ..Default::default()
            },
            kind: EventKind::FileOpen {
                path: path.into(),
                access: FileAccess::Read,
            },
            attribution: None,
        }
    }

    #[test]
    fn prefilter_drops_uninteresting_and_apple_file_events() {
        let mut e = engine();
        assert!(!e.process(open("/bin/cat", "/Users/a/notes.txt")).keep);
        assert!(
            !e.process(open("/System/Library/mds", "/Users/a/.aws/credentials"))
                .keep
        );
        let p = e.process(open("/bin/cat", "/Users/a/.aws/credentials"));
        assert!(p.keep);
        assert_eq!(p.findings.len(), 1);
        assert_eq!(p.findings[0].severity, Severity::High);
        assert!(p.event.attribution.is_some());
        assert!(e.scores.get("bin:/bin/cat", 1) > 0.0);
    }

    const DECOY: &str = "/Users/a/.aws/credentials";
    const OWN: &str = "/usr/local/libexec/leakky/leakky";

    fn with_decoy(path: &str) -> Engine {
        let mut e = engine();
        e.set_decoys([path], Some(OWN.into()));
        e
    }

    fn ids(p: &Processed) -> Vec<&str> {
        p.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn a_decoy_replaces_the_normal_file_alert() {
        // CRED matches this path too: still one alert.
        let mut e = with_decoy(DECOY);
        let p = e.process(open("/bin/cat", DECOY));
        assert_eq!(ids(&p), [DECOY_RULE]);
        let f = &p.findings[0];
        assert_eq!(f.severity, Severity::Critical);
        assert!(!f.detail.contains(".aws"), "{}", f.detail);
        assert!(e.about_decoy(f));
        // off the list again, it's an ordinary file
        e.set_decoys(Vec::<String>::new(), None);
        assert_eq!(ids(&e.process(open("/bin/cat", DECOY))), ["CRED"]);
    }

    #[test]
    fn a_decoy_needs_no_rule_and_an_exact_path() {
        let path = "/Users/a/.ssh/old-server.pem";
        let rules = RuleSet::from_sources(&[]).unwrap();
        let resolver = ActorResolver::new(&ActorsConfig::default()).unwrap();
        let mut e = Engine::new(EngineConfig::default(), rules, resolver);
        e.set_decoys([path], None);
        for same in [
            path.to_owned(),
            path.to_uppercase().replace("/USERS/", "/Users/"),
            format!("/System/Volumes/Data{path}"),
        ] {
            assert_eq!(ids(&e.process(open("/bin/cat", &same))), [DECOY_RULE]);
        }
        for other in [
            "/Users/a/.ssh",
            "/Users/a/.ssh/old-server.pem.bak",
            "/Users/b/.ssh/old-server.pem",
        ] {
            assert!(!e.process(open("/bin/cat", other)).keep, "{other}");
        }
    }

    #[test]
    fn apple_services_and_leakkys_own_decoy_commands_do_not_count() {
        let mut e = with_decoy(DECOY);
        assert!(!e.process(open("/System/Library/mds", DECOY)).keep);
        let by = |exe: &str, args: &[&str]| {
            let mut ev = open(exe, DECOY);
            ev.process.args = args.iter().map(|a| a.to_string()).collect();
            ev
        };
        let hit = |ev: Event| {
            let mut e = with_decoy(DECOY);
            ids(&e.process(ev)).contains(&DECOY_RULE)
        };
        assert!(!hit(by(OWN, &["leakky", "decoys", "helper"])));
        assert!(hit(by(OWN, &["leakky", "export", DECOY])));
        assert!(hit(by("/tmp/leakky", &["leakky", "decoys", "helper"])));
        // Saving the list in Leakky's own folder isn't tampering either.
        let saves = |args: &[&str]| {
            let rules = RuleSet::from_sources(&[(
                "t.yaml".into(),
                "- {id: SELF, title: t, severity: high, when: {kind: file_create, path_glob: \"/Library/Application Support/Leakky/**\"}}".into(),
            )])
            .unwrap();
            let resolver = ActorResolver::new(&ActorsConfig::default()).unwrap();
            let mut e = Engine::new(EngineConfig::default(), rules, resolver);
            e.set_decoys(Vec::<String>::new(), Some(OWN.into()));
            let mut ev = by(OWN, args);
            ev.kind = EventKind::FileCreate {
                path: "/Library/Application Support/Leakky/decoys.json".into(),
            };
            e.process(ev).findings.len()
        };
        assert_eq!(saves(&["leakky", "decoys", "add"]), 0);
        assert_eq!(saves(&["leakky", "export"]), 1);
    }

    #[test]
    fn a_decoy_read_then_an_upload_is_a_leak() {
        let mut e = with_decoy(DECOY);
        let sent = |ts| Event {
            ts,
            kind: EventKind::NetBytes {
                bytes_in: 0,
                bytes_out: 5000,
                interval_ms: 1000,
            },
            ..open("/usr/bin/curl", "/unused")
        };
        assert_eq!(ids(&e.process(open("/usr/bin/curl", DECOY))), [DECOY_RULE]);
        let mut found = vec![];
        let mut c = conn(5, "/usr/bin/curl", None, "203.0.113.9:443", None);
        c.ts = 1000;
        for ev in [c, sent(1500)] {
            found.extend(e.process(ev).findings);
        }
        let seq = found.iter().find(|f| f.rule_id == "LK-SEQ-001").unwrap();
        assert!(e.about_decoy(seq), "its details stay out of the log too");
    }

    #[test]
    fn prefilter_drops_kinds_no_rule_wants() {
        let mut e = engine();
        let xpc = Event {
            kind: EventKind::LocalIpc {
                kind: "xpc".into(),
                path_or_service: "com.apple.x".into(),
            },
            ..open("/Applications/X.app/Contents/MacOS/X", "/unused")
        };
        assert!(!e.process(xpc).keep, "no rule uses local_ipc");
        let tcc = Event {
            kind: EventKind::TccModify {
                service: "kTCCServiceCamera".into(),
                client: "com.x".into(),
                granted: true,
            },
            ..open("/System/Library/tccd", "/unused")
        };
        assert!(e.process(tcc).keep, "state changes are always kept");
    }

    #[test]
    fn two_instances_of_one_app_do_not_correlate() {
        // A keychain read by Chrome #1 must not pair with Chrome #2's traffic.
        let rules = RuleSet::from_sources(&[(
            "t.yaml".into(),
            "- {id: KC, title: kc, severity: high, when: {kind: file_open, path_glob: \"~/Library/Keychains/*.keychain-db\"}, tags: [keychain]}".into(),
        )])
        .unwrap();
        let mut e = Engine::new(
            EngineConfig::default(),
            rules,
            ActorResolver::new(&ActorsConfig::default()).unwrap(),
        );
        let chrome = |pid| ProcessRef {
            pid,
            exe: Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into()),
            signing_id: Some("com.google.Chrome".into()),
            ..Default::default()
        };
        let read = Event {
            process: chrome(1),
            kind: EventKind::FileOpen {
                path: "/Users/a/Library/Keychains/login.keychain-db".into(),
                access: FileAccess::Read,
            },
            ..open("/x", "/y")
        };
        assert_eq!(e.process(read).findings.len(), 1);
        let conn = |pid| Event {
            ts: 2,
            process: chrome(pid),
            kind: EventKind::NetConnection {
                proto: lk_schema::NetProto::Tcp,
                local: None,
                remote: "203.0.113.1:443".into(),
                remote_host: None,
                state: None,
            },
            ..open("/x", "/y")
        };
        let other = e.process(conn(2));
        assert!(
            !other.findings.iter().any(|f| f.rule_id == "LK-SEQ-005"),
            "other instance"
        );
        let same = e.process(conn(1));
        assert!(
            same.findings.iter().any(|f| f.rule_id == "LK-SEQ-005"),
            "same instance still fires"
        );
    }
}
