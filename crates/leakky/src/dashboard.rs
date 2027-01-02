//! Privilege separation for the dashboard (ARCHITECTURE §8–9).
//!
//! The root daemon never runs the web server. It starts this same binary as
//! `leakky dashboard`, as the unprivileged `_leakky` user, and talks to
//! it over the child's stdin/stdout (one JSON message per line):
//!
//! ```text
//!   root daemon ──Init, Nonce, Live, StatusResult, DecoysResult──▶ dashboard (_leakky)
//!               ◀──Ready, BindFailed, SetStatus, Decoys───────────
//! ```
//!
//! The dashboard can read the DB (group `_leakky`, 0640) and nothing else
//! in the data directory: not the token file, snapshots, run state, raw
//! samples or the control socket. Its only ways to change anything are
//! `SetStatus` (Dismiss / Mute / Undo), which the daemon validates, applies
//! and records in the audit log, and `Decoys`, which the daemon answers only
//! if it issued a sign-in in the last 15 minutes itself. A bug in the web server or its libraries is
//! therefore a `_leakky` bug, not a root bug.

use crate::decoys;
use crate::ui::{self, LiveStats, UiState, Writer};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

/// The account the dashboard runs as (created by install.sh).
pub const DASH_USER: &str = "_leakky";
/// How to create that account.
pub const ADD_USER: &str = if cfg!(target_os = "macos") {
    "./install.sh --files (./start.sh does this)"
} else {
    "`sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin _leakky`"
};

/// Longest line accepted on the channel. A compromised dashboard must not be
/// able to make the root daemon buffer unbounded input.
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToDash {
    Init {
        db: PathBuf,
        token: String,
        port: u16,
        started_at: i64,
        explain: Value,
    },
    /// Accept this one-time sign-in nonce.
    Nonce { nonce: String },
    /// Header stats and sensor health.
    Live { stats: Value },
    StatusResult {
        req: u64,
        changed: Vec<i64>,
        muted_until: Option<i64>,
        error: Option<String>,
    },
    DecoysResult {
        req: u64,
        /// The answer (see `decoys::answer`), or why there is none.
        answer: Result<Value, DecoysError>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoysError {
    /// The daemon hasn't issued a sign-in recently.
    NotFresh,
    /// In words, for the user.
    Failed(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromDash {
    Ready {
        port: u16,
    },
    BindFailed {
        error: String,
    },
    SetStatus {
        req: u64,
        ids: Vec<i64>,
        status: String,
        days: u32,
        client: String,
    },
    Decoys {
        req: u64,
        ask: decoys::Ask,
    },
}

// ---------------------------------------------------------------------------
// Dashboard side (unprivileged child)
// ---------------------------------------------------------------------------

type Reply = (Vec<i64>, Option<i64>, Option<String>);

/// The dashboard's handle for asking the daemon to change something.
pub struct DaemonLink {
    out: mpsc::UnboundedSender<FromDash>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    decoys: Mutex<HashMap<u64, oneshot::Sender<Result<Value, DecoysError>>>>,
    next: AtomicU64,
}

impl DaemonLink {
    pub async fn decoys(&self, ask: decoys::Ask) -> Result<Value, DecoysError> {
        let failed = |s: &str| DecoysError::Failed(s.into());
        let req = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.decoys.lock().unwrap().insert(req, tx);
        let sent = self.out.send(FromDash::Decoys { req, ask });
        let reply = tokio::time::timeout(Duration::from_secs(10), rx).await;
        self.decoys.lock().unwrap().remove(&req);
        sent.map_err(|_| failed("Leakky's monitor is gone"))?;
        reply
            .map_err(|_| failed("Leakky's monitor didn't answer"))?
            .map_err(|_| failed("Leakky's monitor is gone"))?
    }

    pub async fn set_status(
        &self,
        ids: Vec<i64>,
        status: &str,
        days: u32,
        client: String,
    ) -> Result<(Vec<i64>, Option<i64>)> {
        let req = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(req, tx);
        self.out
            .send(FromDash::SetStatus {
                req,
                ids,
                status: status.to_owned(),
                days,
                client,
            })
            .context("Leakky daemon is gone")?;
        let reply = tokio::time::timeout(Duration::from_secs(10), rx).await;
        self.pending.lock().unwrap().remove(&req);
        let (changed, until, err) = reply
            .context("Leakky daemon didn't answer")?
            .context("Leakky daemon is gone")?;
        if let Some(e) = err {
            bail!("{e}");
        }
        Ok((changed, until))
    }

    fn answer(&self, req: u64, r: Reply) {
        if let Some(tx) = self.pending.lock().unwrap().remove(&req) {
            let _ = tx.send(r);
        }
    }
}

/// `leakky dashboard`: only ever started by the daemon, as root with
/// `--uid/--gid` of `_leakky`. The very first thing it does is drop to
/// that account for good (before reading any input).
pub async fn run_child(drop_to: Option<(u32, u32)>) -> Result<()> {
    if lk_sensors::is_root() {
        let Some((uid, gid)) = drop_to else {
            bail!("the dashboard must not run as root; Leakky starts it as {DASH_USER}");
        };
        lk_sensors::drop_privileges(uid, gid)
            .with_context(|| format!("dropping to {DASH_USER} ({uid}:{gid})"))?;
    }
    if lk_sensors::is_root() {
        bail!("still root after dropping privileges");
    }
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let Some(first) = lines.next_line().await? else {
        bail!("no init message: `leakky dashboard` is started by `leakky run`");
    };
    let ToDash::Init {
        db,
        token,
        port,
        started_at,
        explain,
    } = serde_json::from_str(&first).context("bad init message")?
    else {
        bail!("first message must be init");
    };

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<FromDash>();
    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(m) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&m) else {
                continue;
            };
            line.push('\n');
            if stdout.write_all(line.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let live: LiveStats = Arc::new(Mutex::new(json!({})));
    let link = DaemonLink {
        out: out_tx.clone(),
        pending: Mutex::default(),
        decoys: Mutex::default(),
        next: AtomicU64::new(1),
    };
    let st = UiState::with_writer(
        &db,
        token,
        port,
        Some(live.clone()),
        explain,
        Writer::Daemon(link),
        started_at,
    )?;

    // Serve; if the port is taken, report it and retry every 30 s.
    let st2 = st.clone();
    let out2 = out_tx.clone();
    tokio::spawn(async move {
        loop {
            match ui::bind(port).await {
                Ok(l) => {
                    let _ = out2.send(FromDash::Ready { port });
                    if let Err(e) = axum::serve(l, ui::router(st2.clone())).await {
                        eprintln!("dashboard: server stopped: {e}");
                    }
                    std::process::exit(1);
                }
                Err(e) => {
                    let _ = out2.send(FromDash::BindFailed {
                        error: format!("{e:#}"),
                    });
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        }
    });

    while let Some(line) = lines.next_line().await? {
        match serde_json::from_str::<ToDash>(&line) {
            Ok(ToDash::Nonce { nonce }) => st.add_nonce(nonce),
            Ok(ToDash::Live { stats }) => *live.lock().unwrap() = stats,
            Ok(ToDash::StatusResult {
                req,
                changed,
                muted_until,
                error,
            }) => {
                if let Writer::Daemon(link) = &st.writer {
                    link.answer(req, (changed, muted_until, error));
                }
            }
            Ok(ToDash::DecoysResult { req, answer }) => {
                if let Writer::Daemon(link) = &st.writer {
                    if let Some(tx) = link.decoys.lock().unwrap().remove(&req) {
                        let _ = tx.send(answer);
                    }
                }
            }
            Ok(ToDash::Init { .. }) | Err(_) => {}
        }
    }
    // stdin closed: the daemon is gone, and so are we.
    Ok(())
}

// ---------------------------------------------------------------------------
// Daemon side (root)
// ---------------------------------------------------------------------------

/// What the daemon knows about its dashboard child.
#[derive(Debug, Default, Clone)]
struct DashStatus {
    pid: Option<u32>,
    /// Serving on this port.
    ready: Option<u16>,
    /// Why it isn't serving, if it isn't.
    problem: Option<String>,
}

pub struct Supervisor {
    status: Mutex<DashStatus>,
    /// Sender into the current child's stdin.
    to_child: Mutex<Option<mpsc::UnboundedSender<ToDash>>>,
    /// When this daemon last issued a sign-in.
    signed_in: Mutex<Option<Instant>>,
}

/// Is a sign-in issued at `at` recent enough for decoys? The dashboard checks
/// the session itself; this is so that a bug there isn't enough. A sign-in
/// code can be used for a minute after it's issued.
fn recent(at: Option<Instant>) -> bool {
    at.is_some_and(|t| t.elapsed() < ui::FRESH_SIGNIN + Duration::from_secs(60))
}

/// uid and gid of `_leakky`, if the account exists (and isn't root).
pub fn dash_ids() -> Option<(u32, u32)> {
    let id = |flag: &str| {
        std::process::Command::new("/usr/bin/id")
            .args([flag, DASH_USER])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
    };
    let (u, g) = (id("-u")?, id("-g")?);
    (u != 0 && g != 0).then_some((u, g))
}

/// Let the dashboard's group read the DB (and nothing else in the data dir:
/// that stays root-only). The directory becomes root:_leakky 0750.
pub fn share_db(data_dir: &Path, db: &Path, gid: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::os::unix::fs::lchown(data_dir, Some(0), Some(gid))?;
    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o750))?;
    for sfx in ["", "-wal", "-shm"] {
        let mut p = db.as_os_str().to_owned();
        p.push(sfx);
        let p = PathBuf::from(p);
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.file_type().is_file() {
            bail!("{} is not a regular file", p.display());
        }
        std::os::unix::fs::lchown(&p, Some(0), Some(gid))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640))?;
    }
    Ok(())
}

pub struct ChildConfig {
    pub db: PathBuf,
    pub token: String,
    pub port: u16,
    pub started_at: i64,
    pub explain: Value,
    pub live: LiveStats,
    pub open_browser: bool,
    /// (uid, gid) to run as.
    pub ids: (u32, u32),
}

impl Supervisor {
    /// Start the dashboard child and keep it running (restarts with backoff).
    pub fn start(cfg: ChildConfig) -> Arc<Self> {
        let sup = Arc::new(Self {
            status: Mutex::new(DashStatus {
                problem: Some("the dashboard is starting".into()),
                ..Default::default()
            }),
            to_child: Mutex::new(None),
            signed_in: Mutex::new(None),
        });
        let s2 = sup.clone();
        tokio::spawn(async move {
            let mut writer: Option<lk_store::Store> = None;
            let mut opened = false;
            let mut backoff = Duration::from_secs(1);
            loop {
                let started = std::time::Instant::now();
                let why = s2.run_once(&cfg, &mut writer, &mut opened).await;
                {
                    let mut st = s2.status.lock().unwrap();
                    st.pid = None;
                    st.ready = None;
                    st.problem = Some(format!("the dashboard stopped ({why}); restarting"));
                }
                *s2.to_child.lock().unwrap() = None;
                tracing::warn!("dashboard stopped: {why}; restarting in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = if started.elapsed() > Duration::from_secs(300) {
                    Duration::from_secs(1)
                } else {
                    (backoff * 2).min(Duration::from_secs(60))
                };
            }
        });
        sup
    }

    /// One child lifetime. Returns why it ended.
    async fn run_once(
        &self,
        cfg: &ChildConfig,
        writer: &mut Option<lk_store::Store>,
        opened: &mut bool,
    ) -> String {
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => return format!("can't locate leakky: {e}"),
        };
        // The child drops to _leakky itself, first thing (see
        // lk_sensors::drop_privileges for why not Command::uid/gid).
        let mut child = match tokio::process::Command::new(exe)
            .arg("dashboard")
            .arg("--uid")
            .arg(cfg.ids.0.to_string())
            .arg("--gid")
            .arg(cfg.ids.1.to_string())
            .env_clear()
            .env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into()),
            )
            .current_dir("/")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return format!("can't start it as {DASH_USER}: {e}"),
        };
        let pid = child.id();
        self.status.lock().unwrap().pid = pid;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return "no pipes".into();
        };
        let (tx, mut rx) = mpsc::unbounded_channel::<ToDash>();
        let _ = tx.send(ToDash::Init {
            db: cfg.db.clone(),
            token: cfg.token.clone(),
            port: cfg.port,
            started_at: cfg.started_at,
            explain: cfg.explain.clone(),
        });
        *self.to_child.lock().unwrap() = Some(tx.clone());
        let pump = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let Ok(mut line) = serde_json::to_string(&m) else {
                    continue;
                };
                line.push('\n');
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
        });

        let mut reader = BufReader::new(stdout);
        let mut live_tick = tokio::time::interval(Duration::from_secs(5));
        let mut buf = Vec::new();
        let why = loop {
            tokio::select! {
                _ = live_tick.tick() => {
                    let stats = cfg.live.lock().unwrap().clone();
                    let _ = tx.send(ToDash::Live { stats });
                }
                r = read_line_capped(&mut reader, &mut buf) => {
                    match r {
                        Ok(false) => break "it exited".to_owned(),
                        Err(e) => break format!("bad message from it: {e}"),
                        Ok(true) => {}
                    }
                    let msg: FromDash = match serde_json::from_slice(&buf) {
                        Ok(m) => m,
                        Err(e) => break format!("bad message from it: {e}"),
                    };
                    match msg {
                        FromDash::Ready { port } => {
                            {
                                let mut st = self.status.lock().unwrap();
                                st.ready = Some(port);
                                st.problem = None;
                            }
                            tracing::info!(port, pid = ?pid, user = DASH_USER, "dashboard serving");
                            if cfg.open_browser && !*opened {
                                *opened = true;
                                let n = ui::random_hex(16).unwrap_or_default();
                                *self.signed_in.lock().unwrap() = Some(Instant::now());
                                let _ = tx.send(ToDash::Nonce { nonce: n.clone() });
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                let url = format!("http://127.0.0.1:{port}/#nonce={n}");
                                let ok = ui::open_in_browser(&url);
                                eprintln!(
                                    "\n  Leakky is running. Dashboard: http://127.0.0.1:{port}{}\n  It stays available until you stop Leakky (Ctrl-C).\n",
                                    if ok { "  (opened in your browser)" } else { "" }
                                );
                            }
                        }
                        FromDash::BindFailed { .. } => {
                            // Name who holds the port (lsof needs root: done here).
                            let msg = ui::port_taken(cfg.port);
                            let mut st = self.status.lock().unwrap();
                            if st.problem.as_deref() != Some(msg.as_str()) {
                                tracing::error!("{msg}");
                            }
                            st.ready = None;
                            st.problem = Some(msg);
                        }
                        FromDash::SetStatus { req, ids, status, days, client } => {
                            let (changed, until, error) = match handle_set_status(writer, &cfg.db, &ids, &status, days, &client) {
                                Ok((c, u)) => (c, u, None),
                                Err(e) => (vec![], None, Some(format!("{e:#}"))),
                            };
                            if error.is_none() {
                                tracing::warn!(?changed, status, days, client = %sanitize(&client), "alert status changed from dashboard");
                            }
                            let _ = tx.send(ToDash::StatusResult { req, changed, muted_until: until, error });
                        }
                        FromDash::Decoys { req, ask } => {
                            let answer = self.decoys(&cfg.db, ask).await;
                            let _ = tx.send(ToDash::DecoysResult { req, answer });
                        }
                    }
                }
            }
        };
        pump.abort();
        let _ = child.kill().await;
        why
    }

    /// One at a time, so a misbehaving dashboard can't pile up helpers.
    async fn decoys(&self, db: &Path, ask: decoys::Ask) -> Result<Value, DecoysError> {
        if !recent(*self.signed_in.lock().unwrap()) {
            return Err(DecoysError::NotFresh);
        }
        if ask != decoys::Ask::List {
            // Not which file: that stays out of the log.
            tracing::warn!("decoys changed from dashboard");
        }
        let dir = db.parent().unwrap_or(Path::new("/")).to_owned();
        match tokio::task::spawn_blocking(move || decoys::answer(&dir, &ask)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(DecoysError::Failed(format!("{e:#}"))),
            Err(_) => Err(DecoysError::Failed("something went wrong".into())),
        }
    }

    /// For `sudo leakky ui`: a fresh nonce plus where to find the dashboard.
    pub fn link(&self) -> Value {
        let st = self.status.lock().unwrap().clone();
        let (Some(port), Some(pid)) = (st.ready, st.pid) else {
            return json!({"ok": false, "error": st.problem.unwrap_or_else(|| "the dashboard isn't running".into())});
        };
        let Some(tx) = self.to_child.lock().unwrap().clone() else {
            return json!({"ok": false, "error": "the dashboard is restarting"});
        };
        let Ok(n) = ui::random_hex(16) else {
            return json!({"ok": false, "error": "no randomness"});
        };
        if tx.send(ToDash::Nonce { nonce: n.clone() }).is_err() {
            return json!({"ok": false, "error": "the dashboard is restarting"});
        }
        *self.signed_in.lock().unwrap() = Some(Instant::now());
        json!({"ok": true, "nonce": n, "port": port, "pid": pid})
    }
}

/// Read one `\n`-terminated line into `buf` (without the newline), refusing
/// lines over [`MAX_LINE`]. Ok(false) at end of input.
async fn read_line_capped<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<bool> {
    use tokio::io::AsyncReadExt;
    buf.clear();
    let n = (&mut *r)
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buf)
        .await?;
    if n == 0 {
        return Ok(false);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > MAX_LINE {
        return Err(std::io::Error::other("line too long"));
    }
    Ok(true)
}

fn sanitize(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// The daemon's check of a dashboard request. The dashboard is less
/// trusted than the daemon, so validate everything again here.
fn handle_set_status(
    writer: &mut Option<lk_store::Store>,
    db: &Path,
    ids: &[i64],
    status: &str,
    days: u32,
    client: &str,
) -> Result<(Vec<i64>, Option<i64>)> {
    let Some(status) = lk_store::AlertStatus::parse(status) else {
        bail!("status must be open, ack or muted");
    };
    if ids.is_empty() || ids.len() > ui::MAX_IDS_PER_CHANGE {
        bail!("between 1 and {} alerts per change", ui::MAX_IDS_PER_CHANGE);
    }
    if writer.is_none() {
        *writer = Some(lk_store::Store::open(db)?);
    }
    ui::apply_status(
        writer.as_mut().unwrap(),
        ids,
        status,
        days.min(ui::MAX_MUTE_DAYS),
        &sanitize(client),
    )
}

/// Root-only channel from `sudo leakky ui` to the daemon: connect, get
/// one JSON line back (a sign-in nonce, the port and the dashboard's pid, or
/// why it isn't available). The socket lives in the data directory; it is
/// 0600 root and the peer must be uid 0.
pub fn serve_control(path: &Path, sup: Option<Arc<Supervisor>>, why_off: String) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("removing old control socket"),
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            let reply = control_reply(
                s.peer_cred().map(|c| c.uid()).ok(),
                sup.as_deref(),
                &why_off,
            );
            let _ = s.write_all(format!("{reply}\n").as_bytes()).await;
        }
    });
    Ok(())
}

fn control_reply(peer_uid: Option<u32>, sup: Option<&Supervisor>, why_off: &str) -> Value {
    if peer_uid != Some(0) {
        return json!({"ok": false, "error": "only root may ask for a sign-in link"});
    }
    match sup {
        None => json!({"ok": false, "error": why_off}),
        Some(s) => s.link(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_trips() {
        let m = FromDash::SetStatus {
            req: 7,
            ids: vec![1, 2],
            status: "muted".into(),
            days: 7,
            client: "dashboard (Safari)".into(),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.contains("\"type\":\"set_status\""), "{s}");
        assert!(matches!(
            serde_json::from_str::<FromDash>(&s).unwrap(),
            FromDash::SetStatus { req: 7, .. }
        ));
    }

    /// The daemon doesn't take the dashboard's word for a recent sign-in.
    #[tokio::test]
    async fn decoys_need_a_signin_the_daemon_issued() {
        let sup = Supervisor {
            status: Mutex::default(),
            to_child: Mutex::new(None),
            signed_in: Mutex::new(None),
        };
        let db = std::env::temp_dir().join("lk-no-such-folder/t.db");
        let ask = || sup.decoys(&db, decoys::Ask::List);
        assert_eq!(ask().await, Err(DecoysError::NotFresh));
        *sup.signed_in.lock().unwrap() =
            Instant::now().checked_sub(ui::FRESH_SIGNIN + Duration::from_secs(61));
        assert_eq!(ask().await, Err(DecoysError::NotFresh));
        *sup.signed_in.lock().unwrap() = Some(Instant::now());
        // Past that check, this folder isn't one to trust.
        assert!(matches!(ask().await, Err(DecoysError::Failed(_))));

        let m = ToDash::DecoysResult {
            req: 1,
            answer: Err(DecoysError::NotFresh),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(matches!(
            serde_json::from_str(&s).unwrap(),
            ToDash::DecoysResult {
                req: 1,
                answer: Err(DecoysError::NotFresh)
            }
        ));
        let bad = r#"{"type":"decoys","req":1,"ask":{"do":"add","kind":"ssh_key","name":null,"home":"/"}}"#;
        assert!(serde_json::from_str::<FromDash>(bad).is_err());
    }

    #[test]
    fn daemon_validates_dashboard_requests() {
        let dir = std::env::temp_dir().join(format!("lg-dash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("t.db");
        let mut w = None;
        assert!(handle_set_status(&mut w, &db, &[1], "delete_everything", 0, "x").is_err());
        assert!(handle_set_status(&mut w, &db, &[], "ack", 0, "x").is_err());
        let many: Vec<i64> = (0..5000).collect();
        assert!(handle_set_status(&mut w, &db, &many, "ack", 0, "x").is_err());
        // a real alert, muted "forever and a day" gets capped
        let id = {
            let mut s = lk_store::Store::open(&db).unwrap();
            let f = lk_schema::Finding {
                rule_id: "R".into(),
                title: "t".into(),
                severity: lk_schema::Severity::High,
                ts: 1,
                actor: lk_schema::Actor::AiAgent { name: "a".into() },
                confidence: lk_schema::Confidence::High,
                detail: "d".into(),
                tags: vec![],
                event_ids: vec![],
                steps: vec![],
            };
            s.record_finding(&f, None).unwrap().alert_id.unwrap()
        };
        let (changed, until) = handle_set_status(
            &mut w,
            &db,
            &[id],
            "muted",
            u32::MAX,
            "evil\u{1b}[2J client",
        )
        .unwrap();
        assert_eq!(changed, [id]);
        let max = lk_sensors::now_ms() + i64::from(ui::MAX_MUTE_DAYS) * 86_400_000 + 1000;
        assert!(until.unwrap() <= max, "capped");
        let audit = w.as_ref().unwrap().audit(1).unwrap();
        assert!(
            !audit[0].client.contains('\u{1b}'),
            "control chars stripped"
        );
        drop(w);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn oversized_lines_are_refused() {
        let big = vec![b'x'; MAX_LINE + 10];
        let mut r = BufReader::new(&big[..]);
        let mut buf = vec![];
        assert!(read_line_capped(&mut r, &mut buf).await.is_err());
        let ok = b"{\"type\":\"ready\",\"port\":1}\n";
        let mut r = BufReader::new(&ok[..]);
        assert!(read_line_capped(&mut r, &mut buf).await.unwrap());
        assert!(matches!(
            serde_json::from_slice::<FromDash>(&buf).unwrap(),
            FromDash::Ready { port: 1 }
        ));
        assert!(!read_line_capped(&mut r, &mut buf).await.unwrap(), "EOF");
    }

    #[test]
    fn control_socket_answers_only_root() {
        let v = control_reply(Some(501), None, "off");
        assert!(v["error"].as_str().unwrap().contains("only root"));
        let v = control_reply(Some(0), None, "the dashboard is turned off (--no-ui)");
        assert!(v["error"].as_str().unwrap().contains("--no-ui"));
    }
}
