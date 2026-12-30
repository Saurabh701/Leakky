//! Local dashboard: read-only API + embedded single-page UI. ARCHITECTURE §8.
//!
//! - Binds 127.0.0.1 only. Every local process (including whatever we're
//!   hunting) can reach localhost, so every API call needs a session.
//! - Login: `sudo leakky ui` asks the daemon over a root-only Unix socket
//!   ([`serve_control`]) for a one-time nonce (valid 60 s), checks that the
//!   program listening on the dashboard port really is the daemon (another
//!   program could have taken the port to impersonate it), and opens the
//!   browser with `#nonce=…`. Nothing secret ever goes over TCP to whoever
//!   happens to listen on the port.
//! - The page trades the nonce for a session id, keeps it in localStorage
//!   and sends it as `X-Leakky-Session`. Not a cookie: browsers send
//!   cookies for 127.0.0.1 to *every* port, so any local program listening
//!   on another port could collect it. localStorage is per origin (port
//!   included). Sessions last 7 days; muting needs one under 15 minutes old.
//! - Host and Origin are checked on every request (DNS rebinding).
//! - Strict CSP; the page loads nothing from the network.
//! - The only writes are alert status changes (Dismiss / Mute / Undo). They
//!   also require an `X-Leakky: 1` header.

use anyhow::{Context, Result};
use axum::{
    extract::{Path as UrlPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use lk_store::query::{sev_rank, EventFilter, EventOut};
use lk_store::Store;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 7878;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const THEME_JS: &str = include_str!("../ui/theme.js");
const SHELL_JS: &str = include_str!("../ui/shell.js");
const HOME_JS: &str = include_str!("../ui/home.js");
const ALERTS_JS: &str = include_str!("../ui/alerts.js");
const PAGES_JS: &str = include_str!("../ui/pages.js");
const DECOYS_JS: &str = include_str!("../ui/decoys.js");
const APP_CSS: &str = include_str!("../ui/app.css");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Live daemon stats shown in the header (updated by `run`).
pub type LiveStats = Arc<Mutex<Value>>;

/// Plain-language text for detections the engine produces itself (the YAML
/// rules carry their own `why`/`advice`).
/// (id, title, why it matters, what to do).
const BUILTIN_EXPLANATIONS: &[(&str, &str, &str, &str)] = &[
    ("LK-SEQ-001", "A secret was read, then sent somewhere new on the internet",
     "A sensitive file was read and, seconds later, the same program sent data to a server it had never contacted before. This is the classic pattern of data theft.",
     "Treat it as a likely leak: stop the tool, then rotate the secret that was read (see evidence)."),
    ("LK-SEQ-002", "A secret was read, then a tool that can send data was started",
     "A sensitive file was read and right after, the same program started a tool that can send data over the network (curl, nc, scp…).",
     "Check what that tool sent and where (evidence)."),
    ("LK-SEQ-003", "Something was downloaded and then run",
     "The program contacted a new server and then ran a program from /tmp or Downloads. Downloaded programs skip the App Store's checks.",
     "Find out what was run. Delete it if you don't trust it."),
    ("LK-SEQ-004", "A program set to start automatically has now run",
     "A program registered to start automatically has actually started.",
     "If you don't recognise it, remove it from Login Items and delete its file."),
    ("LK-SEQ-005", "A saved password was read, then the program went online",
     "A password was taken from the Keychain and the same program then talked to the network.",
     "If you didn't expect this, consider that password exposed and change it."),
    ("LK-DECOY-001", "A program opened one of your decoys",
     "You planted this fake secret, and nothing on your Mac needs it. A program that opens it is looking through your files, which is how password-stealing programs start.",
     "If you don't recognise the program, quit it, go offline and change the real passwords and keys kept nearby. The decoy itself is fake, so nothing in it can be misused. Then replace the decoy: this program now knows the file."),
    ("LK-SELF-002", "Leakky stopped unexpectedly",
     "Leakky didn't record stopping, so it crashed, the Mac lost power or was force-restarted, or something with admin rights killed it. Nothing was monitored during the gap.",
     "If the Mac didn't crash or lose power at that time, find out what had admin rights then (look for sudo prompts or installers you ran)."),
    ("LK-SELF-003", "Leakky was not running",
     "Leakky was stopped normally, and nothing was monitored until it started again.",
     "Nothing to do if you stopped it or restarted the Mac. If you didn't, something with admin rights stopped it."),
    ("LK-BASE-001", "Talked to a new internet address",
     "Leakky is learning what's normal for each program. This is the first time this program talked to this address.",
     "No action needed while learning (first 7 days). Afterwards, check it if it surprises you."),
    ("LK-BASE-002", "Behaves differently since an update",
     "Right after this extension updated, it started doing something it never did before. Updates are a common way malicious code arrives.",
     "Check the extension's publisher and changelog. Uninstall it if you're unsure."),
    ("LK-BASE-003", "Started a program it never started before",
     "First time this program started that other program. Part of learning what's normal.",
     "No action needed."),
    ("LK-BASE-004", "Touched a new kind of private file",
     "First time this program touched this kind of sensitive file.",
     "No action needed by itself; the related alert says more."),
];

/// "Often harmless when…" for the built-in detections.
const BUILTIN_HARMLESS: &[(&str, &str)] = &[
    ("LK-SEQ-001", "you asked a tool or AI assistant to upload something (for example publishing your project)."),
    ("LK-SEQ-002", "you asked a tool or AI assistant to use that login key for something."),
    ("LK-SEQ-003", "you asked a tool or AI assistant to download and run something."),
    ("LK-SEQ-004", "you installed the app that registered it."),
    ("LK-SEQ-005", "a browser or app read its own saved key at startup and then synced with its own servers (for example Chrome talking to Google)."),
    ("LK-DECOY-001", "you opened it yourself, or a backup, search or antivirus program you installed reads every file. For one of those, choose that it's normal."),
    ("LK-SELF-002", "the Mac crashed, lost power, or you force-restarted it."),
    ("LK-SELF-003", "you stopped Leakky (Ctrl-C) or restarted the Mac."),
    ("LK-BASE-001", "almost always: programs talk to new servers all the time."),
    ("LK-BASE-002", "the update added a feature that legitimately needs it."),
    ("LK-BASE-003", "almost always."),
    ("LK-BASE-004", "almost always."),
];

/// Rule id → {title, why, advice, harmless, severity} for the dashboard.
pub fn explanations(rules: &lk_engine::rules::RuleSet) -> Value {
    let mut m = serde_json::Map::new();
    for (id, title, why, advice) in BUILTIN_EXPLANATIONS {
        let harmless = BUILTIN_HARMLESS
            .iter()
            .find(|(i, _)| i == id)
            .map(|(_, h)| *h);
        m.insert(
            (*id).into(),
            json!({"title": title, "why": why, "advice": advice, "harmless": harmless}),
        );
    }
    for r in rules.rules() {
        let d = &r.def;
        m.insert(
            d.id.clone(),
            json!({
                "title": d.title,
                "why": d.why.as_deref().or(d.description.as_deref()),
                "advice": d.advice,
                "harmless": d.often_harmless,
                "severity": d.severity
            }),
        );
    }
    Value::Object(m)
}

/// Where Dismiss / Mute changes go.
pub enum Writer {
    /// Viewer mode (`ui --serve`, e.g. a replay DB): this process writes the
    /// DB itself, opening a read-write connection on first use.
    Direct(Mutex<Option<Store>>),
    /// Live mode: the dashboard runs as the unprivileged `_leakky` user
    /// and can only read the DB, so it asks the root daemon to make the change.
    Daemon(crate::dashboard::DaemonLink),
}

pub struct UiState {
    store: Mutex<Store>,
    pub(crate) writer: Writer,
    db_path: PathBuf,
    explain: Value,
    token: String,
    port: u16,
    /// Browser sessions: id → when created. In memory only, so a restart
    /// signs everyone out.
    sessions: Mutex<HashMap<String, Instant>>,
    nonces: Mutex<HashMap<String, Instant>>,
    /// Daemon mode: ranges end at "now". Viewer mode (a static DB, e.g. a
    /// replay): ranges end at the newest stored event.
    live: Option<LiveStats>,
    /// When this daemon started (lets the page separate older alerts).
    started_at: i64,
}

pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn now_ms() -> i64 {
    lk_sensors::now_ms()
}

/// How long a browser session lasts.
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Muting hides alerts for days, so it needs a recent sign-in (which takes
/// your password). Someone who copied a browser's saved session can still
/// look and dismiss (dismissed alerts come back), but can't silence things.
pub const FRESH_SIGNIN: Duration = Duration::from_secs(15 * 60);

impl UiState {
    pub fn new(
        db: &Path,
        token: String,
        port: u16,
        live: Option<LiveStats>,
        explain: Value,
    ) -> Result<Arc<Self>> {
        Self::with_writer(
            db,
            token,
            port,
            live,
            explain,
            Writer::Direct(Mutex::new(None)),
            now_ms(),
        )
    }

    pub fn with_writer(
        db: &Path,
        token: String,
        port: u16,
        live: Option<LiveStats>,
        explain: Value,
        writer: Writer,
        started_at: i64,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            store: Mutex::new(Store::open_readonly(db)?),
            writer,
            db_path: db.to_owned(),
            explain,
            token,
            port,
            sessions: Mutex::default(),
            nonces: Mutex::default(),
            live,
            started_at,
        }))
    }

    /// Accept a sign-in nonce issued by the daemon (valid 60 s).
    pub fn add_nonce(&self, n: String) {
        let mut m = self.nonces.lock().unwrap();
        m.retain(|_, t| t.elapsed() < Duration::from_secs(60));
        m.insert(n, Instant::now());
    }

    /// One-time login nonce (valid 60 s).
    pub fn issue_nonce(&self) -> Result<String> {
        let n = random_hex(16)?;
        let mut m = self.nonces.lock().unwrap();
        m.retain(|_, t| t.elapsed() < Duration::from_secs(60));
        m.insert(n.clone(), Instant::now());
        Ok(n)
    }

    fn anchor(&self) -> i64 {
        if self.live.is_some() {
            return now_ms();
        }
        let s = self.store.lock().unwrap();
        s.summary(i64::MIN)
            .ok()
            .and_then(|x| x.last_event)
            .map_or_else(now_ms, |t| t + 1)
    }

    /// Age of the request's session, if it has a valid one.
    fn session_age(&self, h: &HeaderMap) -> Option<Duration> {
        let sid = h.get("x-leakky-session")?.to_str().ok()?;
        let mut m = self.sessions.lock().unwrap();
        m.retain(|_, t| t.elapsed() < SESSION_TTL);
        m.iter()
            .find(|(k, _)| constant_time_eq(k.as_bytes(), sid.as_bytes()))
            .map(|(_, t)| t.elapsed())
    }

    /// Signed in recently (or holding the root-only token).
    fn fresh(&self, h: &HeaderMap) -> bool {
        bearer_ok(self, h) || self.session_age(h).is_some_and(|a| a < FRESH_SIGNIN)
    }

    fn allowed_host(&self, h: &str) -> bool {
        h == format!("127.0.0.1:{}", self.port) || h == format!("localhost:{}", self.port)
    }
}

/// Token file next to the DB: create (0600, root-only) or reuse.
///
/// Root-only on purpose: whoever holds it can dismiss and mute alerts, and
/// anything running as the desktop user (the code we watch) could read a
/// user-owned copy. So opening a new dashboard session takes an admin
/// password (`sudo leakky ui`); the session then lasts 7 days, or until the
/// dashboard restarts.
pub fn ensure_token(path: &Path) -> Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_owned();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let token = random_hex(32)?;
    lk_sensors::write_private(path, token.as_bytes())?;
    Ok(token)
}

pub fn token_path(db: &Path) -> PathBuf {
    db.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join("ui.token")
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

/// Host/Origin checks for everything, security headers on every response.
async fn guard(State(st): State<Arc<UiState>>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host_ok = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| st.allowed_host(v));
    let origin_ok = match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => {
            o == format!("http://127.0.0.1:{}", st.port)
                || o == format!("http://localhost:{}", st.port)
        }
    };
    if !host_ok || !origin_ok {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    let mut res = next.run(req).await;
    let hs = res.headers_mut();
    hs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    hs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    hs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn bearer_ok(st: &UiState, h: &HeaderMap) -> bool {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| constant_time_eq(t.as_bytes(), st.token.as_bytes()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// API auth: session header (browser) or bearer token (root scripts).
async fn require_auth(State(st): State<Arc<UiState>>, req: Request, next: Next) -> Response {
    let ok = bearer_ok(&st, req.headers()) || st.session_age(req.headers()).is_some();
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "not signed in: run `sudo leakky ui`"})),
        )
            .into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn asset(ct: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct)], body).into_response()
}

struct ApiError(anyhow::Error);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        tracing::warn!(error = %format!("{:#}", self.0), "ui api error");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("{:#}", self.0)})),
        )
            .into_response()
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

type ApiResult = std::result::Result<Response, ApiError>;

/// Run a DB read off the async runtime.
async fn with_store<T: serde::Serialize + Send + 'static>(
    st: &Arc<UiState>,
    f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
) -> ApiResult {
    let st = st.clone();
    let v = tokio::task::spawn_blocking(move || {
        let s = st.store.lock().unwrap();
        f(&s)
    })
    .await??;
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
struct SessionReq {
    nonce: String,
}

async fn session(State(st): State<Arc<UiState>>, Json(r): Json<SessionReq>) -> ApiResult {
    let valid = {
        let mut m = st.nonces.lock().unwrap();
        m.remove(&r.nonce)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
    };
    if !valid {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "link expired: run `sudo leakky ui` again"})),
        )
            .into_response());
    }
    let sid = random_hex(32)?;
    st.sessions
        .lock()
        .unwrap()
        .insert(sid.clone(), Instant::now());
    Ok(Json(json!({
        "session": sid,
        "expires_in_s": SESSION_TTL.as_secs(),
        "fresh_for_s": FRESH_SIGNIN.as_secs(),
    }))
    .into_response())
}

#[derive(Deserialize)]
struct RangeQ {
    /// Window length in ms (default 24 h).
    range: Option<i64>,
    buckets: Option<i64>,
    limit: Option<i64>,
}

impl RangeQ {
    fn window(&self, st: &UiState) -> (i64, i64) {
        let until = st.anchor();
        (until - self.range.unwrap_or(86_400_000).max(60_000), until)
    }
}

async fn health(State(st): State<Arc<UiState>>) -> ApiResult {
    let live = st.live.as_ref().map(|l| l.lock().unwrap().clone());
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": if st.live.is_some() { "live" } else { "viewer" },
        "now": st.anchor(),
        "started_at": st.live.as_ref().map(|_| st.started_at),
        "stats": live,
    }))
    .into_response())
}

async fn summary(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, until) = q.window(&st);
    with_store(&st, move |s| {
        let mut v = serde_json::to_value(s.summary(since)?)?;
        v["until"] = until.into();
        Ok(v)
    })
    .await
}

async fn timeline(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, until) = q.window(&st);
    let n = q.buckets.unwrap_or(60);
    with_store(&st, move |s| s.timeline(since, until, n)).await
}

async fn alerts(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, _) = q.window(&st);
    let limit = q.limit.unwrap_or(100);
    with_store(&st, move |s| s.alerts_since(since, limit)).await
}

async fn alert(State(st): State<Arc<UiState>>, UrlPath(id): UrlPath<i64>) -> ApiResult {
    with_store(&st, move |s| {
        Ok(s.alert(id)?
            .map(|(a, f)| json!({"alert": a, "findings": f})))
    })
    .await
}

#[derive(Deserialize)]
struct StatusReq {
    status: String,
    /// Several alerts at once ("Dismiss all"); otherwise the path id.
    #[serde(default)]
    ids: Vec<i64>,
    /// Mute length in days; 0 = no end date. Default 30.
    days: Option<u32>,
}

const DEFAULT_MUTE_DAYS: u32 = 30;
/// Limits on one change request (also enforced by the daemon).
pub const MAX_IDS_PER_CHANGE: usize = 1000;
pub const MAX_MUTE_DAYS: u32 = 3650;

/// Apply a status change to `ids`; returns the alerts changed and the mute
/// end time. `days == 0` means no end date. Shared by viewer mode and the
/// daemon's side of the dashboard channel.
pub fn apply_status(
    s: &mut Store,
    ids: &[i64],
    status: lk_store::AlertStatus,
    days: u32,
    client: &str,
) -> Result<(Vec<i64>, Option<i64>)> {
    let now = now_ms();
    let muted_until = (status == lk_store::AlertStatus::Muted && days > 0)
        .then(|| now + i64::from(days.min(MAX_MUTE_DAYS)) * 86_400_000);
    let ch = lk_store::StatusChange {
        status,
        muted_until,
        now,
        client,
    };
    let changed = ids
        .iter()
        .map(|i| s.set_alert_status(*i, ch))
        .collect::<Result<Vec<_>>>()?;
    Ok((changed, muted_until))
}

/// "dashboard (Safari on macOS)"-ish label for the audit log, from the
/// User-Agent. Informational only (a caller can send anything).
fn client_label(headers: &HeaderMap) -> String {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ua.contains("LeakkyApp/") {
        return "dashboard (Leakky app)".into();
    }
    let browser = ["Edg/", "Firefox/", "Chrome/", "Safari/", "curl/"]
        .iter()
        .find(|b| ua.contains(**b))
        .map(|b| b.trim_end_matches('/'))
        .map(|b| if b == "Edg" { "Edge" } else { b });
    match browser {
        Some(b) => format!("dashboard ({b})"),
        None if ua.is_empty() => "dashboard (no user agent)".into(),
        None => format!("dashboard ({})", ua.chars().take(40).collect::<String>()),
    }
}

/// POST /api/alerts/{id}/status and /api/alerts/status (bulk).
async fn set_status(
    State(st): State<Arc<UiState>>,
    id: Option<UrlPath<i64>>,
    headers: HeaderMap,
    Json(r): Json<StatusReq>,
) -> ApiResult {
    if headers.get("x-leakky").and_then(|v| v.to_str().ok()) != Some("1") {
        return Ok((StatusCode::FORBIDDEN, "missing X-Leakky header").into_response());
    }
    let Some(status) = lk_store::AlertStatus::parse(&r.status) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "status must be open, ack or muted"})),
        )
            .into_response());
    };
    if status == lk_store::AlertStatus::Muted && !st.fresh(&headers) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "fresh_signin",
                "message": "Muting needs a sign-in from the last 15 minutes. Run `sudo leakky ui`, then mute from the tab it opens. (This stops a program that copied your browser's saved sign-in from silencing alerts.)"
            })),
        )
            .into_response());
    }
    let ids: Vec<i64> = match id {
        Some(UrlPath(i)) => vec![i],
        None => r.ids,
    };
    if ids.len() > MAX_IDS_PER_CHANGE {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("at most {MAX_IDS_PER_CHANGE} alerts per change")})),
        )
            .into_response());
    }
    let days = r.days.unwrap_or(DEFAULT_MUTE_DAYS).min(MAX_MUTE_DAYS);
    let client = client_label(&headers);
    let (changed, muted_until) = match &st.writer {
        Writer::Daemon(link) => {
            link.set_status(ids, status.as_str(), days, client.clone())
                .await?
        }
        Writer::Direct(_) => {
            let st2 = st.clone();
            let c2 = client.clone();
            tokio::task::spawn_blocking(move || {
                let Writer::Direct(rw) = &st2.writer else {
                    unreachable!()
                };
                let mut guard = rw.lock().unwrap();
                if guard.is_none() {
                    *guard = Some(Store::open(&st2.db_path)?);
                }
                apply_status(guard.as_mut().unwrap(), &ids, status, days, &c2)
            })
            .await??
        }
    };
    tracing::warn!(
        ?changed,
        status = status.as_str(),
        mute_days = (status == lk_store::AlertStatus::Muted).then_some(days),
        %client,
        "alert status changed from dashboard"
    );
    Ok(
        Json(json!({"changed": changed, "status": status.as_str(), "muted_until": muted_until}))
            .into_response(),
    )
}

/// POST /api/decoys: list, add, replace or remove decoys. Even looking needs
/// a recent sign-in: only the user should know where they are.
async fn decoys(
    State(st): State<Arc<UiState>>,
    headers: HeaderMap,
    Json(ask): Json<crate::decoys::Ask>,
) -> ApiResult {
    use crate::dashboard::DecoysError;
    if headers.get("x-leakky").and_then(|v| v.to_str().ok()) != Some("1") {
        return Ok((StatusCode::FORBIDDEN, "missing X-Leakky header").into_response());
    }
    let answer = match &st.writer {
        _ if !st.fresh(&headers) => Err(DecoysError::NotFresh),
        Writer::Daemon(link) => link.decoys(ask).await,
        Writer::Direct(_) => Err(DecoysError::Failed(
            "this is a saved recording, so there are no decoys here".into(),
        )),
    };
    Ok(match answer {
        Ok(v) => Json(v).into_response(),
        Err(DecoysError::NotFresh) => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "fresh_signin",
                "message": "Decoys need a sign-in from the last 15 minutes. Run `sudo leakky ui`, then use the tab it opens."
            })),
        )
            .into_response(),
        Err(DecoysError::Failed(m)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "failed", "message": m})),
        )
            .into_response(),
    })
}

async fn audit(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    with_store(&st, move |s| s.audit(limit)).await
}

async fn actors(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, _) = q.window(&st);
    let limit = q.limit.unwrap_or(50);
    with_store(&st, move |s| s.actors(since, limit)).await
}

async fn notes(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, _) = q.window(&st);
    with_store(&st, move |s| s.notes(since)).await
}

async fn kinds(State(st): State<Arc<UiState>>, Query(q): Query<RangeQ>) -> ApiResult {
    let (since, _) = q.window(&st);
    with_store(&st, move |s| s.kinds(since)).await
}

/// Add a human summary (same wording as the CLI) and the attribution chain.
fn present(e: EventOut) -> Value {
    let parsed: Option<lk_schema::Event> = serde_json::from_value(e.event.clone()).ok();
    let summary = parsed
        .as_ref()
        .map(lk_engine::describe)
        .unwrap_or_else(|| e.kind.clone());
    let chain: Vec<String> = parsed
        .as_ref()
        .and_then(|p| p.attribution.as_ref())
        .map(|a| a.chain.iter().map(crate::pipeline::short).collect())
        .unwrap_or_default();
    let mut v = serde_json::to_value(&e).unwrap_or(Value::Null);
    v["summary"] = lk_store::redact::redact_str(&summary).into_owned().into();
    v["chain"] = chain.into();
    v
}

#[derive(Deserialize)]
struct EventsQ {
    range: Option<i64>,
    min_severity: Option<String>,
    kind: Option<String>,
    actor: Option<String>,
    q: Option<String>,
    before: Option<i64>,
    limit: Option<i64>,
}

async fn events(State(st): State<Arc<UiState>>, Query(q): Query<EventsQ>) -> ApiResult {
    let until = st.anchor();
    let nonempty = |s: Option<String>| s.filter(|x| !x.trim().is_empty());
    let f = EventFilter {
        since: until - q.range.unwrap_or(86_400_000).max(60_000),
        min_severity: q.min_severity.as_deref().and_then(sev_rank),
        kind: nonempty(q.kind),
        actor: nonempty(q.actor),
        text: nonempty(q.q),
        before_id: q.before,
        limit: q.limit.unwrap_or(100),
    };
    with_store(&st, move |s| {
        Ok(s.events(&f)?.into_iter().map(present).collect::<Vec<_>>())
    })
    .await
}

async fn event(State(st): State<Arc<UiState>>, UrlPath(id): UrlPath<i64>) -> ApiResult {
    with_store(&st, move |s| {
        let Some(e) = s.event(id)? else {
            return Ok(Value::Null);
        };
        Ok(json!({"event": present(e), "findings": s.findings_for_event(id)?}))
    })
    .await
}

pub fn router(st: Arc<UiState>) -> Router {
    let api = Router::new()
        .route("/api/health", get(health))
        .route(
            "/api/rules",
            get(|State(st): State<Arc<UiState>>| async move { Json(st.explain.clone()) }),
        )
        .route("/api/summary", get(summary))
        .route("/api/timeline", get(timeline))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{id}", get(alert))
        .route(
            "/api/alerts/{id}/status",
            post(
                |st: State<Arc<UiState>>, id: UrlPath<i64>, h: HeaderMap, b: Json<StatusReq>| {
                    set_status(st, Some(id), h, b)
                },
            ),
        )
        .route(
            "/api/alerts/status",
            post(
                |st: State<Arc<UiState>>, h: HeaderMap, b: Json<StatusReq>| {
                    set_status(st, None, h, b)
                },
            ),
        )
        .route("/api/decoys", post(decoys))
        .route("/api/audit", get(audit))
        .route("/api/actors", get(actors))
        .route("/api/kinds", get(kinds))
        .route("/api/notes", get(notes))
        .route("/api/events", get(events))
        .route("/api/events/{id}", get(event))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_auth));
    Router::new()
        .route(
            "/",
            get(|| async { asset("text/html; charset=utf-8", INDEX_HTML) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/theme.js",
            get(|| async { asset("text/javascript; charset=utf-8", THEME_JS) }),
        )
        .route(
            "/shell.js",
            get(|| async { asset("text/javascript; charset=utf-8", SHELL_JS) }),
        )
        .route(
            "/home.js",
            get(|| async { asset("text/javascript; charset=utf-8", HOME_JS) }),
        )
        .route(
            "/alerts.js",
            get(|| async { asset("text/javascript; charset=utf-8", ALERTS_JS) }),
        )
        .route(
            "/pages.js",
            get(|| async { asset("text/javascript; charset=utf-8", PAGES_JS) }),
        )
        .route(
            "/decoys.js",
            get(|| async { asset("text/javascript; charset=utf-8", DECOYS_JS) }),
        )
        .route(
            "/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route("/api/session", post(session))
        .merge(api)
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}

pub async fn serve(st: Arc<UiState>) -> Result<()> {
    let listener = bind(st.port).await?;
    axum::serve(listener, router(st)).await?;
    Ok(())
}

pub(crate) async fn bind(port: u16) -> Result<tokio::net::TcpListener> {
    let addr = format!("127.0.0.1:{port}");
    tokio::net::TcpListener::bind(&addr).await.with_context(|| {
        format!("can't listen on {addr}: is another Leakky (or something else) using that port? Try --ui-port")
    })
}

/// Programs listening on TCP `port` (any address): (pid, executable).
pub fn port_holders(port: u16) -> Vec<(i32, String)> {
    let out = std::process::Command::new(lk_sensors::platform::LSOF)
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output();
    let mut pids: Vec<i32> = out
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| l.strip_prefix('p')?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    pids.sort_unstable();
    pids.dedup();
    pids.into_iter()
        .map(|pid| {
            let exe = std::process::Command::new("/bin/ps")
                .args(["-o", "comm=", "-p", &pid.to_string()])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default();
            (pid, if exe.is_empty() { "?".into() } else { exe })
        })
        .collect()
}

pub(crate) fn describe_holders(h: &[(i32, String)]) -> String {
    if h.is_empty() {
        return "another program".into();
    }
    h.iter()
        .map(|(p, e)| format!("{e} (pid {p})"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn port_taken(port: u16) -> String {
    format!(
        "port {port} is taken by {}, so the Leakky dashboard isn't running. \
         If you didn't start that program, it may be pretending to be the dashboard: \
         don't trust what http://127.0.0.1:{port} shows. Leakky retries every 30 s.",
        describe_holders(&port_holders(port))
    )
}

pub fn control_path(db: &Path) -> PathBuf {
    db.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join("control.sock")
}

/// Open a URL in the desktop user's browser. Under sudo that's the invoking
/// user (never a root browser session); as a launchd daemon there's no
/// one to open it for, so return false and let the caller print the link.
pub fn open_in_browser(url: &str) -> bool {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .filter(|u| u.parse::<u32>().is_ok());
    let status = match uid {
        Some(uid) => std::process::Command::new("/usr/bin/sudo")
            .args(["-u", &format!("#{uid}"), lk_sensors::platform::OPEN, url])
            .status(),
        None if lk_sensors::is_root() => return false,
        None => std::process::Command::new(lk_sensors::platform::OPEN)
            .arg(url)
            .status(),
    };
    status.is_ok_and(|s| s.success())
}

// ---------------------------------------------------------------------------
// `leakky ui`: ask the running daemon for a one-time link, open it.
// ---------------------------------------------------------------------------

pub fn open_url(url: &str, open: bool) {
    println!("{url}");
    if open {
        // Never as root: under sudo this opens in the invoking user's browser.
        open_in_browser(url);
    }
}

pub fn launch(db: &Path, open: bool) -> Result<()> {
    if !lk_sensors::is_root() {
        anyhow::bail!(
            "opening the dashboard takes your password, so that other programs on this Mac \
             can't sign in and hide alerts. Run: sudo leakky ui"
        );
    }
    let path = control_path(db);
    let mut s = std::os::unix::net::UnixStream::connect(&path).with_context(|| {
        format!(
            "Leakky doesn't seem to be running (no {}). Start it with ./start.sh or ./install.sh",
            path.display()
        )
    })?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    let v: Value = serde_json::from_str(buf.trim()).context("unexpected reply from Leakky")?;
    if v["ok"] != json!(true) {
        anyhow::bail!("{}", v["error"].as_str().unwrap_or("Leakky refused"));
    }
    let (Some(port), Some(pid), Some(nonce)) =
        (v["port"].as_u64(), v["pid"].as_i64(), v["nonce"].as_str())
    else {
        anyhow::bail!("unexpected reply from Leakky: {buf}");
    };
    let port = port as u16;
    // The daemon is serving, but is it the only thing on that port? Another
    // program could also listen there (e.g. on localhost/IPv6) and pose as
    // the dashboard.
    let holders = port_holders(port);
    let others: Vec<_> = holders
        .iter()
        .filter(|(p, _)| i64::from(*p) != pid)
        .cloned()
        .collect();
    if !others.is_empty() {
        anyhow::bail!(
            "not opening the dashboard: besides Leakky (pid {pid}), port {port} is also held by {}. \
             If you didn't start that, it may be trying to pose as the dashboard.",
            describe_holders(&others)
        );
    }
    open_url(&format!("http://127.0.0.1:{port}/#nonce={nonce}"), open);
    Ok(())
}

/// Viewer mode: serve a DB file without the daemon (e.g. replay output).
pub async fn serve_viewer(db: &Path, port: u16, open: bool, explain: Value) -> Result<()> {
    if lk_sensors::is_root() {
        anyhow::bail!(
            "don't serve a dashboard as root: a bug in the web server would then be a root bug. \
             Run `leakky ui --serve` as yourself (copy the DB somewhere you can read first)"
        );
    }
    let st = UiState::new(db, random_hex(32)?, port, None, explain)?;
    let nonce = st.issue_nonce()?;
    let url = format!("http://127.0.0.1:{port}/#nonce={nonce}");
    let server = tokio::spawn(serve(st));
    tokio::time::sleep(Duration::from_millis(150)).await;
    if server.is_finished() {
        return server.await?;
    }
    eprintln!(
        "Serving {} read-only. Link valid for 60 s; Ctrl-C to stop.",
        db.display()
    );
    open_url(&url, open);
    server.await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;

    fn state() -> (Arc<UiState>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "lg-ui-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("t.db");
        drop(Store::open(&db).unwrap());
        (
            UiState::new(&db, "t".repeat(64), 7878, None, json!({})).unwrap(),
            dir,
        )
    }

    fn req(method: &str, uri: &str, host: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host)
    }

    async fn status(r: &Router, rq: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = r.clone().oneshot(rq).await.unwrap();
        let (p, b) = res.into_parts();
        (
            p.status,
            p.headers,
            String::from_utf8_lossy(&to_bytes(b, 1 << 20).await.unwrap()).into_owned(),
        )
    }

    #[tokio::test]
    async fn auth_flow_and_guards() {
        let (st, dir) = state();
        let r = router(st.clone());
        let h = "127.0.0.1:7878";

        // static page is public, with CSP
        let (s, hs, body) = status(&r, req("GET", "/", h).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        // every script and stylesheet the page asks for is served, and nothing
        // is inline (the CSP would block it)
        let assets: Vec<&str> = body
            .split(['"', '\''])
            .filter(|s| s.starts_with('/') && (s.ends_with(".js") || s.ends_with(".css")))
            .collect();
        assert_eq!(assets.len(), 8, "{assets:?}");
        for a in assets {
            let (s, _, text) = status(&r, req("GET", a, h).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::OK, "{a}");
            // names, paths and commands come from programs we don't trust
            for unsafe_html in [
                "innerHTML =",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
            ] {
                assert!(!text.contains(unsafe_html), "{a} uses {unsafe_html}");
            }
        }
        assert!(!body.contains("<script>") && !body.contains("style="));
        assert!(hs[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'"));

        // DNS rebinding: foreign Host or Origin is refused
        let (s, _, _) = status(
            &r,
            req("GET", "/", "evil.example:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _, _) = status(
            &r,
            req("GET", "/api/summary", h)
                .header(header::ORIGIN, "http://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // API needs a session
        let (s, _, _) = status(
            &r,
            req("GET", "/api/summary", h).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // `sudo leakky ui` gets a nonce over the control socket
        let nonce = st.issue_nonce().unwrap();

        // browser trades the nonce for a session id, once; no cookie
        let login = |n: &str| {
            req("POST", "/api/session", h)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"nonce": n}).to_string()))
                .unwrap()
        };
        let (s, hs, body) = status(&r, login(&nonce)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            hs.get(header::SET_COOKIE).is_none(),
            "cookies leak to other ports"
        );
        let sid = serde_json::from_str::<Value>(&body).unwrap()["session"]
            .as_str()
            .unwrap()
            .to_owned();
        let (s, _, _) = status(&r, login(&nonce)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "nonce is single-use");

        // a wrong session id gets nothing
        let (s, _, _) = status(
            &r,
            req("GET", "/api/summary", h)
                .header("x-leakky-session", "0".repeat(64))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        for path in [
            "/api/summary",
            "/api/timeline?buckets=10",
            "/api/alerts",
            "/api/actors",
            "/api/kinds",
            "/api/events?min_severity=high",
            "/api/health",
            "/api/rules",
            "/api/notes",
            "/api/audit",
        ] {
            let (s, _, body) = status(
                &r,
                req("GET", path, h)
                    .header("x-leakky-session", &sid)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{path}: {body}");
        }

        // expired sessions stop working
        st.sessions.lock().unwrap().insert(
            sid.clone(),
            Instant::now() - SESSION_TTL - Duration::from_secs(1),
        );
        let (s, _, _) = status(
            &r,
            req("GET", "/api/summary", h)
                .header("x-leakky-session", &sid)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn dismiss_and_mute() {
        let (st, dir) = state();
        // one alert in the DB
        let alert_id = {
            let mut w = Store::open(dir.join("t.db")).unwrap();
            let f = lk_schema::Finding {
                rule_id: "LK-FILE-001".into(),
                title: "t".into(),
                severity: lk_schema::Severity::High,
                ts: 1,
                actor: lk_schema::Actor::AiAgent {
                    name: "claude-code".into(),
                },
                confidence: lk_schema::Confidence::High,
                detail: "d".into(),
                tags: vec![],
                event_ids: vec![],
                steps: vec![],
            };
            w.record_finding(&f, None).unwrap().alert_id.unwrap()
        };
        let r = router(st.clone());
        let h = "127.0.0.1:7878";
        let auth = format!("Bearer {}", "t".repeat(64));
        let post = |status: &str, csrf: bool, auth: Option<&str>| {
            let mut b = req("POST", &format!("/api/alerts/{alert_id}/status"), h)
                .header(header::CONTENT_TYPE, "application/json");
            if csrf {
                b = b.header("x-leakky", "1");
            }
            if let Some(a) = auth {
                b = b.header(header::AUTHORIZATION, a);
            }
            b.body(Body::from(json!({ "status": status }).to_string()))
                .unwrap()
        };
        assert_eq!(
            status(&r, post("ack", true, None)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(&r, post("ack", false, Some(&auth))).await.0,
            StatusCode::FORBIDDEN,
            "CSRF header required"
        );
        assert_eq!(
            status(&r, post("bogus", true, Some(&auth))).await.0,
            StatusCode::BAD_REQUEST
        );
        for want in ["muted", "open", "ack"] {
            let (s, _, body) = status(&r, post(want, true, Some(&auth))).await;
            assert_eq!(s, StatusCode::OK, "{body}");
            let got: String = st
                .store
                .lock()
                .unwrap()
                .alert(alert_id)
                .unwrap()
                .unwrap()
                .0
                .status;
            assert_eq!(got, want);
        }
        // bulk
        let (s, _, body) = status(
            &r,
            req("POST", "/api/alerts/status", h)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-leakky", "1")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    json!({"status": "muted", "ids": [alert_id]}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let until = v["muted_until"]
            .as_i64()
            .expect("mutes default to an end date");
        assert!(until > now_ms() + 29 * 86_400_000);

        // every change is in the audit log, newest first
        let (s, _, body) = status(
            &r,
            req("GET", "/api/audit", h)
                .header(header::AUTHORIZATION, &auth)
                .header(header::USER_AGENT, "Mozilla/5.0 Safari/605.1.15")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
        let actions: Vec<&str> = rows.iter().filter_map(|r| r["action"].as_str()).collect();
        assert_eq!(actions, ["mute", "dismiss", "unmute", "mute"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn even_seeing_decoys_needs_a_recent_signin() {
        let (st, dir) = state();
        let r = router(st.clone());
        let (old, fresh) = ("a".repeat(64), "b".repeat(64));
        {
            let mut s = st.sessions.lock().unwrap();
            let before = Instant::now() - FRESH_SIGNIN - Duration::from_secs(1);
            s.insert(old.clone(), before);
            s.insert(fresh.clone(), Instant::now());
        }
        let post = |sid: &str, csrf: bool, body: &str| {
            let mut b = req("POST", "/api/decoys", "127.0.0.1:7878")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-leakky-session", sid);
            if csrf {
                b = b.header("x-leakky", "1");
            }
            b.body(Body::from(body.to_owned())).unwrap()
        };
        let list = r#"{"do":"list"}"#;
        let (s, _, _) = status(&r, post("nobody", true, list)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _, body) = status(&r, post(&old, true, list)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(body.contains("fresh_signin"), "{body}");
        let (s, _, _) = status(&r, post(&fresh, false, list)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "CSRF header required");
        // a recording has no root monitor to ask
        let (s, _, body) = status(&r, post(&fresh, true, list)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(body.contains("saved recording"), "{body}");
        let (s, _, _) = status(&r, post(&fresh, true, r#"{"do":"plant"}"#)).await;
        assert!(s.is_client_error());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn muting_needs_a_recent_signin() {
        let (st, dir) = state();
        let alert_id = {
            let mut w = Store::open(dir.join("t.db")).unwrap();
            let f = lk_schema::Finding {
                rule_id: "LK-FILE-001".into(),
                title: "t".into(),
                severity: lk_schema::Severity::High,
                ts: 1,
                actor: lk_schema::Actor::AiAgent {
                    name: "claude-code".into(),
                },
                confidence: lk_schema::Confidence::High,
                detail: "d".into(),
                tags: vec![],
                event_ids: vec![],
                steps: vec![],
            };
            w.record_finding(&f, None).unwrap().alert_id.unwrap()
        };
        let r = router(st.clone());
        let old = "a".repeat(64);
        st.sessions.lock().unwrap().insert(
            old.clone(),
            Instant::now() - FRESH_SIGNIN - Duration::from_secs(1),
        );
        let post = |sid: &str, status: &str| {
            req(
                "POST",
                &format!("/api/alerts/{alert_id}/status"),
                "127.0.0.1:7878",
            )
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-leakky", "1")
            .header("x-leakky-session", sid)
            .body(Body::from(json!({ "status": status }).to_string()))
            .unwrap()
        };
        let (s, _, body) = status(&r, post(&old, "muted")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("fresh_signin"));
        let (s, _, _) = status(&r, post(&old, "ack")).await;
        assert_eq!(s, StatusCode::OK, "an older session may still dismiss");
        let fresh = "b".repeat(64);
        st.sessions
            .lock()
            .unwrap()
            .insert(fresh.clone(), Instant::now());
        let (s, _, body) = status(&r, post(&fresh, "muted")).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn finds_who_listens_on_a_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = port_holders(port);
        assert!(
            h.iter().any(|(p, _)| *p == std::process::id() as i32),
            "{h:?}"
        );
    }

    #[test]
    fn audit_client_labels() {
        let mut h = HeaderMap::new();
        assert_eq!(client_label(&h), "dashboard (no user agent)");
        h.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Macintosh) AppleWebKit Chrome/131.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        assert_eq!(client_label(&h), "dashboard (Chrome)");
        h.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) LeakkyApp/0.1.0"
                .parse()
                .unwrap(),
        );
        assert_eq!(client_label(&h), "dashboard (Leakky app)");
    }
}
