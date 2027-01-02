//! `leakky run`: the daemon. Needs root + Full Disk Access (eslogger).
//!
//! M0 scope: sensors → engine → SQLite, findings logged to stderr.
//! Serious new alerts also raise a desktop notification (see notify.rs).

use crate::config::Loaded;
use crate::pipeline::{short, Pipeline};
use anyhow::{bail, Context, Result};
use lk_engine::attribution::ActorResolver;
use lk_engine::score::{notify_policy, NotifyPolicy};
use lk_engine::{Engine, EngineConfig};
use lk_schema::{EventKind, ProcessRef};
#[cfg(not(target_os = "linux"))]
use lk_sensors::{
    eslogger::EsloggerSensor, names::NamesSensor, netpoll::NetPollSensor,
    persistence::PersistenceSensor,
};
use lk_sensors::{inventory::InventorySensor, now_ms, Sensor};
use lk_store::redact::redact_str;
use lk_store::{Retention, Store};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use tokio::signal::unix::{signal, SignalKind};

pub struct Options<'a> {
    pub db: &'a Path,
    pub include_write: bool,
    pub include_task_read: bool,
    /// Save 30 s of raw eslogger output into the data directory.
    pub sample_raw: bool,
    /// Development escape hatch for [`check_paths`].
    pub allow_unsafe_paths: bool,
    /// Watch every user, not just the one logged in at the screen.
    pub all_users: bool,
    /// Lowest severity that raises a desktop notification; None = off.
    pub notify: Option<lk_schema::Severity>,
    /// Dashboard port; None disables it.
    pub ui_port: Option<u16>,
    /// Open the dashboard in the (sudo) user's browser once it's listening.
    pub open_browser: bool,
}

/// Existing processes, so events from already-running apps attribute.
fn ps_snapshot() -> Vec<ProcessRef> {
    if cfg!(target_os = "linux") {
        // `ps` cuts names short there.
        return lk_sensors::kernel::processes(Path::new("/proc"));
    }
    let run = |fmt: &str| {
        Command::new("/bin/ps")
            .args(["-axww", "-o", fmt])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    // `args` can't be split reliably (spaces in paths); whitespace split is
    // a best effort until exec events give us real argv.
    let args: HashMap<i32, Vec<String>> = run("pid=,args=")
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.parse().ok()?, it.map(str::to_owned).collect()))
        })
        .collect();
    run("pid=,ppid=,uid=,comm=")
        .lines()
        .filter_map(|l| {
            // comm (the exe path) is last and may contain spaces
            let (f, exe) = split_fields(l, 3)?;
            let pid: i32 = f[0].parse().ok()?;
            Some(ProcessRef {
                pid,
                ppid: f[1].parse().ok(),
                uid: f[2].parse().ok(),
                exe: Some(exe.to_owned()),
                args: args.get(&pid).cloned().unwrap_or_default(),
                ..Default::default()
            })
        })
        .collect()
}

/// First `n` whitespace-separated fields, plus the untouched remainder.
fn split_fields(line: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut rest = line.trim_start();
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let end = rest.find(char::is_whitespace)?;
        fields.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    (!rest.is_empty()).then_some((fields, rest))
}

/// Hold an exclusive lock for the life of the daemon; fail fast with the
/// other instance's pid if it's taken. The OS releases it if we crash.
fn lock_instance(path: &Path) -> Result<std::fs::File> {
    use std::io::{Read, Seek, Write};
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    if f.try_lock().is_err() {
        let mut other = String::new();
        let _ = f.read_to_string(&mut other);
        let other = other.trim();
        bail!(
            "another Leakky is already running on {} (pid {}). Stop it first: Ctrl-C in its terminal, or `sudo kill {}`.",
            path.parent().unwrap_or(path).display(),
            if other.is_empty() { "?" } else { other },
            if other.is_empty() { "<pid>" } else { other }
        );
    }
    f.set_len(0)?;
    f.rewind()?;
    write!(f, "{}", std::process::id())?;
    f.flush()?;
    Ok(f)
}

/// Everything root will execute, read rules from, or write into must be
/// changeable only by root. Otherwise anything running as a normal user (the
/// kind of code Leakky watches) could swap the binary or rules to gain
/// root or blind us, or plant symlinks so root overwrites system files.
/// Returns one line per problem.
fn check_paths(data_dir: &Path, rules_dir: Option<&Path>) -> Vec<String> {
    use lk_sensors::secure::check_trusted;
    let mut problems = vec![];
    let mut check = |what: &str, p: &Path| {
        if let Err(e) = check_trusted(p) {
            problems.push(format!("{what}: {e}"));
        }
    };
    match std::env::current_exe() {
        Ok(exe) => check("the leakky program", &exe),
        Err(_) => check("the leakky program", Path::new("/nonexistent")),
    }
    if let Some(dir) = rules_dir {
        check("the rules directory", dir);
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                check("a rules file", &e.path());
            }
        }
    }
    check("the data directory", data_dir);
    problems
}

/// Below this much free disk, keep only events that explain a finding. A
/// program could otherwise fill the disk to make the daemon fail.
const MIN_FREE_BYTES: u64 = 2 << 30;

/// Storage budget: the database plus its write-ahead log stays under 60 MB.
/// Checked every minute: above 45 MB the oldest routine activity is deleted
/// down to 40 MB and the space is returned to the disk. Peak growth is a few
/// MB a minute, so the gap to 60 MB is the safety margin; above 55 MB only
/// activity behind a finding is stored until the next trim.
pub const STORAGE_CAP: u64 = 60 << 20;
const TRIM_ABOVE: u64 = 45 << 20;
const TRIM_TO: u64 = 40 << 20;
const STORE_ONLY_FINDINGS_ABOVE: u64 = 55 << 20;
// The thresholds must stay in this order, or the cap isn't protected.
const _: () = assert!(
    TRIM_TO < TRIM_ABOVE
        && TRIM_ABOVE < STORE_ONLY_FINDINGS_ABOVE
        && STORE_ONLY_FINDINGS_ABOVE < STORAGE_CAP
);
const STORAGE: &str = "Saving what Leakky notices";

/// Free bytes on the volume holding `dir` (via df: no unsafe statvfs).
fn free_bytes(dir: &Path) -> Option<u64> {
    let out = Command::new("/bin/df").arg("-k").arg(dir).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let kb: u64 = text
        .lines()
        .nth(1)?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    Some(kb * 1024)
}

fn db_bytes(db: &Path) -> u64 {
    ["", "-wal"]
        .iter()
        .filter_map(|sfx| {
            let mut p = db.as_os_str().to_owned();
            p.push(sfx);
            std::fs::metadata(p).ok().map(|m| m.len())
        })
        .sum()
}

/// Why storage is constrained right now, if it is. (Leakky's own 60 MB
/// budget isn't a problem: it's enforced quietly by trimming.)
fn storage_problem(free: Option<u64>) -> Option<String> {
    let f = free.filter(|f| *f < MIN_FREE_BYTES)?;
    Some(format!(
        "only {:.1} GB free on the disk, so only activity behind a finding is being kept and the raw \
         activity log has gaps. If you didn't expect this, look for something filling the disk.",
        f as f64 / (1u64 << 30) as f64
    ))
}

/// Trim the database to its budget, logging what went.
fn trim(store: &mut Store, db: &Path, why: &str) {
    let before = db_bytes(db);
    match store.enforce_budget(TRIM_TO) {
        Ok(st) if st != lk_store::BudgetStats::default() => tracing::info!(
            ?st,
            why,
            "storage budget: {} -> {} (cap {})",
            crate::cleanup::mb(before),
            crate::cleanup::mb(db_bytes(db)),
            crate::cleanup::mb(STORAGE_CAP)
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "storage budget"),
    }
}

/// Events from other people's processes are ignored unless `--all-users`:
/// system and root processes (below the first person's uid) are always
/// watched, as they can touch the user's files; human users only if they're at the screen.
fn watched_process(uid: Option<u32>, console: Option<u32>) -> bool {
    match uid {
        Some(u) if u >= lk_sensors::platform::FIRST_PERSON_UID => Some(u) == console,
        _ => true,
    }
}

/// Watch the decoys now on the list, if it changed. A list that can't be read
/// leaves the ones already watched as they are.
fn load_decoys(w: &mut crate::decoys::Watcher, engine: &mut Engine, own_exe: &Option<String>) {
    match w.changed() {
        Some(Ok(paths)) => engine.set_decoys(paths, own_exe.clone()),
        Some(Err(e)) => {
            tracing::warn!(error = %format!("{e:#}"), "can't read the list of decoys")
        }
        None => {}
    }
}

/// The signals that stop the daemon cleanly, and how each is recorded in
/// the run state (shown as "Leakky was not running" at the next start).
struct StopSignals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
    /// Closing the terminal that runs ./start.sh. Unhandled, it killed the
    /// daemon without recording a stop, so it was reported as "stopped
    /// unexpectedly".
    hup: tokio::signal::unix::Signal,
}

impl StopSignals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.int.recv() => "stopped with Ctrl-C",
            _ = self.term.recv() => "stopped by SIGTERM: launchctl, a system shutdown, or `kill`",
            _ = self.hup.recv() => "its terminal window was closed",
        }
    }
}

/// Cache of app bundle path → CFBundleIdentifier (read from Info.plist).
#[derive(Default)]
struct BundleIds {
    tried: std::collections::HashSet<String>,
}

impl BundleIds {
    fn ensure(&mut self, resolver: &mut ActorResolver, exe: &str) {
        let Some(app) = lk_engine::attribution::app_bundle_path(exe) else {
            return;
        };
        if !self.tried.insert(app.to_owned()) {
            return;
        }
        let plist = format!("{app}/Contents/Info.plist");
        let id = Command::new("/usr/bin/plutil")
            .args(["-extract", "CFBundleIdentifier", "raw", "-o", "-", &plist])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
        if let Some(id) = id.filter(|s| !s.is_empty()) {
            resolver.bundle_ids.insert(app.to_owned(), id);
        }
    }
}

pub async fn run(cfg: Loaded, o: Options<'_>) -> Result<()> {
    if cfg!(target_os = "linux") {
        if !lk_sensors::is_root() {
            bail!("`leakky run` needs root to see what programs do. Try `sudo leakky run`; `leakky doctor` shows what's missing.");
        }
        if o.include_write || o.include_task_read || o.sample_raw {
            bail!(
                "--include-write, --include-task-read and --sample-raw only work on macOS so far"
            );
        }
    }
    if !lk_sensors::is_root() {
        bail!("`leakky run` needs root and Full Disk Access (for eslogger). Try `sudo leakky run`; `leakky doctor` shows what's missing.");
    }
    // One daemon per data directory: two would double the eslogger cost and
    // write the same DB (and an old instance would keep the dashboard port).
    let data_dir =
        o.db.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
    lk_sensors::secure::ensure_private_dir(data_dir)
        .with_context(|| format!("creating {}", data_dir.display()))?;
    let problems = check_paths(data_dir, cfg.dir.as_deref());
    if !problems.is_empty() {
        let list = problems
            .iter()
            .map(|p| format!("  - {p}"))
            .collect::<Vec<_>>()
            .join("\n");
        if o.allow_unsafe_paths {
            tracing::warn!("--allow-unsafe-paths: running with files a normal user can change (development only):\n{list}");
        } else {
            bail!(
                "refusing to run as root with files a normal user can change:\n{list}\n\n\
                 Anything running as that user could replace them to gain root or switch Leakky off.\n\
                 Start it with ./start.sh or install it with ./install.sh (both use root-owned copies),\n\
                 or pass --allow-unsafe-paths while developing."
            );
        }
    }
    let _instance_lock = lock_instance(&data_dir.join("leakky.lock"))?;
    let explain = crate::ui::explanations(&cfg.rules);
    let titles = explain.clone(); // plain alert titles for notifications
    let mut notifier = crate::notify::Notifier::new(
        // Desktop notifications are macOS only so far.
        o.notify.filter(|_| cfg!(target_os = "macos")),
    );
    let store = Store::open(o.db).with_context(|| format!("opening {}", o.db.display()))?;
    let mut resolver = cfg.resolver()?;
    let mut bundles = BundleIds::default();
    let snapshot = ps_snapshot();
    for p in &snapshot {
        if let Some(exe) = &p.exe {
            bundles.ensure(&mut resolver, exe);
        }
    }
    let mut engine = Engine::new(EngineConfig::default(), cfg.rules, resolver);
    let start = now_ms();
    for p in &snapshot {
        engine.table.upsert(p, start);
    }
    let own_exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let mut decoys = crate::decoys::Watcher::new(data_dir);
    load_decoys(&mut decoys, &mut engine, &own_exe);
    let mut pl = Pipeline::new(engine, store);
    let nb = pl.load_baselines()?;
    // Bring the database within its 60 MB budget before watching (an older
    // database can be far bigger; the first trim also converts it so space
    // can be returned without rewriting the file from then on).
    if db_bytes(o.db) > TRIM_ABOVE || !pl.store.incremental().unwrap_or(true) {
        trim(&mut pl.store, o.db, "at start-up");
    }
    // Did the previous run end normally? A gap in monitoring is evidence.
    let (mut runstate, gap) = crate::runstate::Tracker::start(data_dir, now_ms());
    if let Some(f) = gap {
        if f.severity >= lk_schema::Severity::Medium {
            tracing::warn!(rule = %f.rule_id, "{}: {}", f.title, f.detail);
        } else {
            tracing::info!(rule = %f.rule_id, "{}: {}", f.title, f.detail);
        }
        pl.store.record_finding(&f, None)?;
    }
    tracing::info!(db = %o.db.display(), rules = pl.engine.rules.len(), processes = snapshot.len(), baselines = nb, rules_from = %cfg.origin, "leakky running");

    // Sensor snapshots live next to the DB (same root-only directory).
    let state_dir =
        o.db.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
    let mut health = crate::health::Health::new(now_ms());
    let live: crate::ui::LiveStats =
        std::sync::Arc::new(std::sync::Mutex::new(serde_json::json!({})));
    // The dashboard runs as a separate, unprivileged process (see
    // dashboard.rs): this root process never serves HTTP.
    let mut supervisor = None;
    let mut why_off = "the dashboard is turned off (started with --no-ui)".to_owned();
    if let Some(port) = o.ui_port {
        match (
            crate::dashboard::dash_ids(),
            crate::ui::ensure_token(&crate::ui::token_path(o.db)),
        ) {
            (Some(ids), Ok(token)) => match crate::dashboard::share_db(data_dir, o.db, ids.1) {
                Ok(()) => {
                    supervisor = Some(crate::dashboard::Supervisor::start(
                        crate::dashboard::ChildConfig {
                            db: o.db.to_owned(),
                            token,
                            port,
                            started_at: now_ms(),
                            explain,
                            live: live.clone(),
                            open_browser: o.open_browser,
                            ids,
                        },
                    ));
                }
                Err(e) => why_off = format!("can't let the dashboard read the database: {e:#}"),
            },
            (None, _) => {
                why_off = format!(
                    "the `{}` account the dashboard runs as doesn't exist: run {}",
                    crate::dashboard::DASH_USER,
                    crate::dashboard::ADD_USER
                )
            }
            (_, Err(e)) => why_off = format!("dashboard key: {e:#}"),
        }
        if supervisor.is_none() {
            tracing::error!("dashboard not started: {why_off}");
            eprintln!("\n  Leakky is running, but its dashboard is NOT: {why_off}\n");
        }
    }
    if let Err(e) =
        crate::dashboard::serve_control(&crate::ui::control_path(o.db), supervisor.clone(), why_off)
    {
        tracing::warn!(error = %format!("{e:#}"), "`leakky ui` won't be able to sign in");
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(10_000);
    #[cfg(target_os = "linux")]
    let sensors: Vec<Box<dyn Sensor>> = vec![
        Box::new(lk_sensors::kernel::KernelSensor),
        Box::new(lk_sensors::packets::NamesSensor),
        Box::new(InventorySensor {
            state_path: Some(state_dir.join("inventory-snapshot.json")),
            all_users: o.all_users,
            ..Default::default()
        }),
    ];
    #[cfg(not(target_os = "linux"))]
    let sensors: Vec<Box<dyn Sensor>> = vec![
        Box::new(EsloggerSensor {
            include_write: o.include_write,
            include_task_read: o.include_task_read,
            sample: o.sample_raw.then(|| {
                let p = state_dir.join("eslogger-sample.ndjson");
                tracing::info!(
                    path = %p.display(),
                    "raw sample is root-only (it has unredacted paths and commands): `sudo cp` it to read"
                );
                (p, std::time::Duration::from_secs(30))
            }),
        }),
        Box::new(NetPollSensor::default()),
        Box::new(PersistenceSensor {
            state_path: Some(state_dir.join("persist-snapshot.json")),
            all_users: o.all_users,
            ..Default::default()
        }),
        Box::new(NamesSensor),
        Box::new(InventorySensor {
            state_path: Some(state_dir.join("inventory-snapshot.json")),
            all_users: o.all_users,
            ..Default::default()
        }),
    ];
    // Each sensor task is watched: when one ends, health shows it as down.
    let ended: std::sync::Arc<std::sync::Mutex<Vec<(&'static str, String)>>> = Default::default();
    let handles: Vec<_> = sensors
        .into_iter()
        .map(|s| {
            let name = s.name();
            let h = s.spawn(tx.clone());
            let abort = h.abort_handle();
            let ended = ended.clone();
            tokio::spawn(async move {
                let why = match h.await {
                    Ok(Ok(())) => "stopped".to_owned(),
                    Ok(Err(e)) => format!("{e:#}"),
                    Err(e) if e.is_cancelled() => return,
                    Err(e) => format!("crashed: {e}"),
                };
                ended.lock().unwrap().push((name, why));
            });
            (name, abort)
        })
        .collect();
    drop(tx);
    let mut health_tick = tokio::time::interval(std::time::Duration::from_secs(10));
    let mut reported: Vec<(&'static str, String)> = vec![];
    let mut access_missing_at: Option<lk_schema::TsMs> = None;

    let mut stops = StopSignals::new()?;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
    let mut last_prune = 0i64;
    let retention = Retention::default();
    let started = now_ms();
    let mut stop_reason: Option<&str> = None;
    let mut store_failing = false;
    let mut hosts = crate::hostnames::HostCache::default();
    // Who's at the screen (refreshed every 10 s); see `watched_process`.
    let mut console = lk_sensors::console_uid();
    tracing::info!(
        scope = if o.all_users { "all users" } else { "the user logged in at the screen" },
        uid = ?console,
        "watching"
    );
    let mut stats_tick = tokio::time::interval(std::time::Duration::from_secs(60));
    let mut last_events = 0u64;
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Some(mut ev) = ev else { break };
                // Website names: remembered in memory, never stored on their own.
                if let EventKind::HostnameSeen { ip, host, via } = &ev.kind {
                    hosts.insert(ip, host, via == "tls", ev.ts);
                    continue;
                }
                // Name the destination, so people see "github.com", not an address.
                if let EventKind::NetConnection { remote, remote_host, .. } = &mut ev.kind {
                    if remote_host.is_none() {
                        *remote_host = hosts.lookup(remote, ev.ts).map(str::to_owned);
                    }
                }
                // Polled network events carry only a pid: take the owner
                // from the process table.
                let uid = ev
                    .process
                    .uid
                    .or_else(|| pl.engine.table.get(ev.process.pid).and_then(|p| p.uid));
                if !o.all_users && !watched_process(uid, console) {
                    continue;
                }
                if let EventKind::SensorHealth { sensor, status, detail } = &ev.kind {
                    // Heartbeats only update the health view; status changes
                    // are also stored so the raw log shows when we were blind.
                    if health.report(*sensor, status, detail.as_deref(), ev.ts) {
                        if let Err(e) = pl.handle(ev) {
                            tracing::warn!(error = %format!("{e:#}"), "storing sensor health");
                        }
                    }
                    continue;
                }
                if let EventKind::ProcessExec { child, .. } = &ev.kind {
                    if let Some(exe) = &child.exe {
                        bundles.ensure(&mut pl.engine.resolver, exe);
                    }
                }
                let decoy = pl.engine.decoy_opened(&ev);
                // A store error (e.g. disk full) must not stop monitoring:
                // that would let anything that fills the disk switch us off.
                let h = match pl.handle(ev) {
                    Ok(h) => {
                        if store_failing {
                            store_failing = false;
                            tracing::warn!("database writes work again");
                            health.condition("storage", STORAGE, None, now_ms());
                        }
                        h
                    }
                    Err(e) => {
                        if !store_failing {
                            tracing::error!(error = %format!("{e:#}"), "can't write to the database; still watching, findings go to this log only");
                        }
                        store_failing = true;
                        health.condition(
                            "storage",
                            STORAGE,
                            Some(("degraded", format!("can't write to Leakky's database ({e:#}): new findings only appear in the log"))),
                            now_ms(),
                        );
                        continue;
                    }
                };
                let chain: Vec<String> = h.attribution.iter().flat_map(|a| a.chain.iter().map(short)).collect();
                for (f, rec) in h.findings {
                    // Which files are decoys stays out of the log.
                    let detail = if pl.engine.about_decoy(&f) {
                        "a decoy was opened (see the dashboard)".into()
                    } else {
                        redact_str(&f.detail)
                    };
                    let chain = chain.join(" ← ");
                    // The notifier sees every finding (it logs muted and
                    // repeat skips itself). Who's at the screen is read now,
                    // not from the 10 s tick: after a fast user switch, a
                    // stale uid would show the alert to the previous user.
                    let at_screen = lk_sensors::console_uid();
                    if let Some(n) = notifier.on_finding(&f, &rec, decoy.as_deref().filter(|_| f.rule_id == lk_engine::DECOY_RULE), &titles, now_ms(), at_screen.is_some()) {
                        if let Some(uid) = at_screen {
                            crate::notify::send(n, uid);
                        }
                    }
                    if rec.muted {
                        tracing::debug!(rule = %f.rule_id, actor = %f.actor.key(), "muted finding");
                        continue;
                    }
                    match notify_policy(f.severity) {
                        NotifyPolicy::Immediate => tracing::warn!(severity = ?f.severity, rule = %f.rule_id, actor = %f.actor.key(), %chain, "{}: {detail}", f.title),
                        NotifyPolicy::HourlyDigest => tracing::info!(severity = ?f.severity, rule = %f.rule_id, actor = %f.actor.key(), %chain, "{}: {detail}", f.title),
                        NotifyPolicy::UiOnly => tracing::debug!(severity = ?f.severity, rule = %f.rule_id, actor = %f.actor.key(), "{}: {detail}", f.title),
                    }
                }
            }
            _ = stats_tick.tick() => {
                // No log file (running in a terminal) is the usual error here.
                if let Ok(true) = crate::cleanup::own_output()
                    .and_then(|f| crate::cleanup::cap_log(f, Path::new(crate::cleanup::LOG)))
                {
                    tracing::info!("log passed 10 MB: emptied, last part kept in leakky.log.1");
                }
                let st = &pl.stats;
                let findings: u64 = st.findings.values().sum();
                let mut kinds: Vec<_> = st.by_kind.iter().collect();
                kinds.sort_by(|a, b| b.1.cmp(a.1));
                let top: Vec<String> = kinds.iter().take(8).map(|(k, n)| format!("{k}={n}")).collect();
                let top = top.join(" ");
                tracing::info!(
                    events_per_s = (st.events - last_events) / 60,
                    events = st.events,
                    kept = st.kept,
                    dropped = st.dropped,
                    findings,
                    processes = pl.engine.table.len(),
                    not_stored = st.not_stored,
                    names = hosts.len(),
                    db_kb = db_bytes(o.db) / 1024,
                    %top,
                    "stats"
                );
                let mut l = live.lock().unwrap();
                let sensors = l.get("sensors").cloned();
                let needs_access = l.get("needs_access").cloned();
                let access_starting = l.get("access_starting").cloned();
                *l = serde_json::json!({
                    "events_per_s": (st.events - last_events) / 60,
                    "events": st.events,
                    "kept": st.kept,
                    "dropped": st.dropped,
                    "not_stored": st.not_stored,
                    "findings": findings,
                    "processes": pl.engine.table.len(),
                    "by_kind": st.by_kind,
                    "not_stored": st.not_stored,
                    "db_bytes": db_bytes(o.db),
                });
                if let Some(s) = sensors {
                    l["sensors"] = s;
                }
                if let Some(n) = needs_access {
                    l["needs_access"] = n;
                }
                if let Some(n) = access_starting {
                    l["access_starting"] = n;
                }
                drop(l);
                last_events = st.events;
                runstate.alive(now_ms());
                if db_bytes(o.db) > TRIM_ABOVE {
                    trim(&mut pl.store, o.db, "over 45 MB");
                }
                let problem = storage_problem(free_bytes(data_dir));
                let saving = problem.is_some() || db_bytes(o.db) > STORE_ONLY_FINDINGS_ABOVE;
                if saving != pl.saving_space {
                    match &problem {
                        Some(p) => tracing::warn!("storage: {p}"),
                        None if saving => tracing::warn!("storage: near the 60 MB cap, storing only activity behind findings until the next trim"),
                        None => tracing::info!("storage: storing everything again"),
                    }
                }
                pl.saving_space = saving;
                if !store_failing {
                    health.condition("storage", STORAGE, problem.map(|p| ("degraded", p)), now_ms());
                }
                match pl.store.expire_mutes(now_ms()) {
                    Ok(ids) if !ids.is_empty() => tracing::info!(?ids, "mutes expired"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "expiring mutes"),
                }
            }
            _ = health_tick.tick() => {
                let now = now_ms();
                load_decoys(&mut decoys, &mut pl.engine, &own_exe);
                let at_screen = lk_sensors::console_uid();
                if let (Some(n), Some(uid)) = (notifier.flush(now, at_screen.is_some()), at_screen) {
                    crate::notify::send(n, uid);
                }
                let c = lk_sensors::console_uid();
                if c != console {
                    tracing::info!(uid = ?c, "watching the user now logged in at the screen");
                    console = c;
                }
                for (name, why) in ended.lock().unwrap().drain(..) {
                    tracing::error!(sensor = name, error = %why, "sensor stopped");
                    health.task_ended(name, why, now);
                }
                let problems = health.problems(now);
                for (name, status, detail) in &problems {
                    if !reported.iter().any(|(n, s)| n == name && s == status) {
                        tracing::warn!(sensor = name, status, detail = detail.as_deref().unwrap_or(""), "Leakky is partly blind");
                    }
                }
                for (name, _) in &reported {
                    if !problems.iter().any(|(n, ..)| n == name) {
                        tracing::info!(sensor = name, "sensor working again");
                    }
                }
                reported = problems.iter().map(|(n, s, _)| (*n, s.clone())).collect();
                // Tell the page when the cause is the one thing the user must
                // switch on, so it can show how instead of a sensor error.
                let es_down = problems.iter().any(|(n, ..)| *n == "es");
                let needs_access = es_down && !lk_sensors::has_full_disk_access();
                if needs_access {
                    access_missing_at = Some(now);
                }
                let mut l = live.lock().unwrap();
                l["sensors"] = health.to_json(now);
                l["needs_access"] = needs_access.into();
                l["access_starting"] =
                    (es_down && !needs_access && just_granted(access_missing_at, now)).into();
                drop(l);
            }
            _ = tick.tick() => {
                let now = now_ms();
                if let Err(e) = pl.save_baselines(now) {
                    tracing::warn!(error = %format!("{e:#}"), "saving baselines");
                }
                if let Some(why) = crate::cleanup::due(
                    now,
                    runstate.state.last_cleanup,
                    started,
                    crate::cleanup::local_hour(),
                    pl.saving_space,
                ) {
                    // Delete, then give the space back to the disk.
                    let before = crate::cleanup::db_size(o.db);
                    match pl.store.prune(now, retention) {
                        Ok(st) => {
                            let shrunk = if pl.store.incremental().unwrap_or(false)
                                || crate::cleanup::can_compact(free_bytes(data_dir), before)
                            {
                                pl.store.compact().map(|()| true)
                            } else {
                                Ok(false)
                            };
                            let after = crate::cleanup::db_size(o.db);
                            match shrunk {
                                Ok(true) => tracing::info!(?why, removed = ?st, "daily clean-up: database {} -> {}", crate::cleanup::mb(before), crate::cleanup::mb(after)),
                                Ok(false) => tracing::warn!(?why, removed = ?st, "daily clean-up: removed old records, but not enough free disk to shrink the database ({})", crate::cleanup::mb(before)),
                                Err(e) => tracing::warn!(?why, error = %format!("{e:#}"), "daily clean-up: shrinking the database failed"),
                            }
                        }
                        Err(e) => tracing::warn!(error = %format!("{e:#}"), "daily clean-up"),
                    }
                    runstate.cleaned(now);
                    last_prune = now;
                }
                if now - last_prune > 3_600_000 {
                    match pl.store.prune(now, retention) {
                        Ok(st) => tracing::info!(?st, "retention prune"),
                        Err(e) => tracing::warn!(error = %format!("{e:#}"), "retention prune"),
                    }
                    last_prune = now;
                }
            }
            why = stops.next() => { stop_reason = Some(why); break }
        }
    }
    // Record the stop first: everything after this can fail or be cut short
    // (and the next start reports a missing record as "stopped unexpectedly").
    runstate.stopped(now_ms(), stop_reason.unwrap_or("all sensors stopped"));
    let n = pl.save_baselines(now_ms())?;
    tracing::info!(
        baselines = n,
        events = pl.stats.events,
        kept = pl.stats.kept,
        "leakky stopping"
    );
    for (name, why) in ended.lock().unwrap().drain(..) {
        tracing::error!(sensor = name, error = %why, "sensor stopped");
    }
    for (_, abort) in handles {
        abort.abort();
    }
    if stop_reason.is_none() {
        // Non-zero so launchd (KeepAlive SuccessfulExit=false) restarts us.
        bail!("all sensors stopped");
    }
    Ok(())
}

/// Full Disk Access was missing until moments ago, so file monitoring is
/// still starting. After two minutes it's a fault like any other.
fn just_granted(missing_at: Option<lk_schema::TsMs>, now: lk_schema::TsMs) -> bool {
    missing_at.is_some_and(|t| now - t < 120_000)
}

#[cfg(test)]
mod tests {
    use super::{just_granted, split_fields};

    #[test]
    fn a_fault_is_not_called_starting_for_long() {
        assert!(!just_granted(None, 1_000_000), "access was never missing");
        assert!(just_granted(Some(1_000_000), 1_010_000));
        assert!(!just_granted(Some(1_000_000), 1_120_000));
    }

    #[test]
    fn second_instance_is_refused() {
        let dir = std::env::temp_dir().join(format!("lg-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("leakky.lock");
        let first = super::lock_instance(&p).unwrap();
        let err = format!("{:#}", super::lock_instance(&p).unwrap_err());
        assert!(err.contains(&std::process::id().to_string()), "{err}");
        drop(first);
        // Other tests spawn processes; a child can hold an inherited copy of
        // the lock for a moment between fork and exec. Give it a few tries.
        let released = (0..50).any(|_| {
            super::lock_instance(&p).is_ok()
                || (
                    std::thread::sleep(std::time::Duration::from_millis(10)),
                    false,
                )
                    .1
        });
        assert!(released, "released when the holder exits");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn only_the_screen_user_and_system_processes() {
        use super::watched_process;
        const ANA: u32 = lk_sensors::platform::FIRST_PERSON_UID;
        assert!(watched_process(Some(0), Some(ANA)), "root");
        assert!(watched_process(Some(88), Some(ANA)), "system daemon");
        assert!(watched_process(None, Some(ANA)), "unknown (sensor events)");
        assert!(watched_process(Some(ANA), Some(ANA)));
        assert!(!watched_process(Some(ANA + 1), Some(ANA)), "another person");
        assert!(!watched_process(Some(ANA), None), "nobody at the screen");
    }

    #[tokio::test]
    async fn closing_the_terminal_is_a_clean_stop() {
        let mut stops = super::StopSignals::new().unwrap();
        // Send ourselves a real SIGHUP (handled now, so it can't kill the test).
        let ok = std::process::Command::new("/bin/kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let why = tokio::time::timeout(std::time::Duration::from_secs(5), stops.next())
            .await
            .expect("SIGHUP is handled");
        assert_eq!(why, "its terminal window was closed");
    }

    #[test]
    fn storage_guard() {
        use super::{storage_problem, MIN_FREE_BYTES};
        assert_eq!(storage_problem(Some(MIN_FREE_BYTES * 10)), None);
        assert!(storage_problem(Some(MIN_FREE_BYTES - 1))
            .unwrap()
            .contains("GB free"));
        assert_eq!(
            storage_problem(None),
            None,
            "unknown free space isn't an alarm"
        );
        assert!(super::free_bytes(std::path::Path::new("/")).is_some_and(|b| b > 0));
    }

    #[test]
    fn refuses_user_writable_paths() {
        // Tests run as a normal user from target/, so everything is "unsafe".
        let dir = std::env::temp_dir().join(format!("lg-paths-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = super::check_paths(&dir, Some(&dir));
        assert!(
            p.iter().any(|l| l.starts_with("the leakky program:")),
            "{p:?}"
        );
        assert!(
            p.iter().any(|l| l.starts_with("the rules directory:")),
            "{p:?}"
        );
        assert!(
            p.iter().any(|l| l.starts_with("the data directory:")),
            "{p:?}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn splits_ps_lines() {
        let (f, rest) = split_fields(
            "  812     1   501 /Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            3,
        )
        .unwrap();
        assert_eq!(f, ["812", "1", "501"]);
        assert_eq!(
            rest,
            "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
        );
        assert!(split_fields("1 2", 3).is_none());
    }
}
