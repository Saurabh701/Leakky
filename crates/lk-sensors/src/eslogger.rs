//! `es` sensor: Endpoint Security events via Apple's `/usr/bin/eslogger` (macOS 13+).
//! Needs root + Full Disk Access on the responsible process. See ARCHITECTURE §4.1.
//!
//! eslogger's JSON mirrors the C structs in `<EndpointSecurity/ESMessage.h>`
//! (same field names; unions appear as an object keyed by the active member).
//! Field shapes for the less common events are written from those headers and
//! are verified by `fixtures/eslogger/` recordings when available; unknown
//! shapes are skipped, never guessed.

use crate::{has_full_disk_access, is_root, now_ms, Check, CheckStatus, EventTx, Sensor};
use lk_schema::{Event, EventKind, FileAccess, PersistenceItem, ProcessRef, Source};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::task::JoinHandle;

pub const ESLOGGER: &str = "/usr/bin/eslogger";

/// Events subscribed in v1 (ARCHITECTURE §4.1). `write` is opt-in (very noisy).
/// All names verified against `eslogger --list-events` on macOS 26.5.
/// `get_task_read` is opt-in (`include_task_read`): sysmond, the service
/// behind Activity Monitor and `ps`, emits ~100/s of them whenever anything
/// polls process info (91% of a measured 30 s sample), and eslogger
/// pays to serialize each even though we drop them.
/// `proc_check` (in the design's list) is left out: it fires for every
/// `ps`/Activity Monitor refresh, no rule uses it, and eslogger pays to
/// serialize each one.
pub const EVENTS: &[&str] = &[
    "exec",
    "fork",
    "exit",
    "open",
    "rename",
    "unlink",
    "create",
    "tcc_modify",
    "btm_launch_item_add",
    "btm_launch_item_remove",
    "get_task",
    "remote_thread_create",
    "uipc_connect",
    "xpc_connect",
    "sudo",
    "su",
    "authorization_petition",
    "xp_malware_detected",
    "screensharing_attach",
    "cs_invalidated",
];

#[derive(Default)]
pub struct EsloggerSensor {
    pub include_write: bool,
    pub include_task_read: bool,
    /// Copy the first N seconds of raw eslogger output to this file (for
    /// checking event shapes and volume). Written 0600 and root-owned: it
    /// holds unredacted paths and argv. Must be inside the daemon's own
    /// root-only data directory (the caller ensures that).
    pub sample: Option<(std::path::PathBuf, Duration)>,
}

struct Sampler {
    out: std::io::BufWriter<std::fs::File>,
    until: std::time::Instant,
}

impl Sampler {
    fn open(path: &std::path::Path, dur: Duration) -> anyhow::Result<Self> {
        let f = crate::secure::create_private(path)?;
        Ok(Self {
            out: std::io::BufWriter::new(f),
            until: std::time::Instant::now() + dur,
        })
    }
}

impl Sensor for EsloggerSensor {
    fn name(&self) -> &'static str {
        "es"
    }

    fn check(&self) -> Vec<Check> {
        vec![
            Check::cond(
                "eslogger present",
                std::path::Path::new(ESLOGGER).exists(),
                CheckStatus::Fail,
                "requires macOS 13+",
            ),
            Check::cond(
                "running as root",
                is_root(),
                CheckStatus::Warn,
                "needed for `leakky run`: use sudo",
            ),
            Check::cond(
                "Full Disk Access",
                has_full_disk_access(),
                CheckStatus::Warn,
                "needed for `leakky run`: grant FDA to your terminal (dev) or the leakky binary (daemon) \
                 in System Settings → Privacy & Security → Full Disk Access",
            ),
        ]
    }

    fn spawn(mut self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
        tokio::spawn(async move {
            let mut events: Vec<&str> = EVENTS.to_vec();
            if self.include_write {
                events.push("write");
            }
            if self.include_task_read {
                events.push("get_task_read");
            }
            let mut backoff = Duration::from_secs(1);
            loop {
                let started = std::time::Instant::now();
                let mut sampler = match self.sample.take() {
                    Some((p, d)) => match Sampler::open(&p, d) {
                        Ok(s) => {
                            tracing::info!(path = %p.display(), secs = d.as_secs(), "sampling raw eslogger output");
                            Some(s)
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, path = %p.display(), "cannot open sample file");
                            None
                        }
                    },
                    None => None,
                };
                let res = run_once(&events, &tx, &mut sampler).await;
                if tx.is_closed() {
                    return Ok(());
                }
                let detail = match &res {
                    Ok(status) => format!("eslogger exited: {status}"),
                    Err(e) => format!("eslogger failed: {e:#}"),
                };
                tracing::warn!("{detail}; restarting in {backoff:?}");
                if tx
                    .send(crate::health_event(Source::Es, "restarting", &detail))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
                // Waiting for the user to switch on Full Disk Access: notice soon.
                let wait = if has_full_disk_access() {
                    backoff
                } else {
                    backoff.min(Duration::from_secs(5))
                };
                tokio::time::sleep(wait).await;
                // A run that lasted a while resets the backoff.
                backoff = if started.elapsed() > Duration::from_secs(300) {
                    Duration::from_secs(1)
                } else {
                    (backoff * 2).min(Duration::from_secs(60))
                };
            }
        })
    }
}

async fn run_once(
    events: &[&str],
    tx: &EventTx,
    sampler: &mut Option<Sampler>,
) -> anyhow::Result<std::process::ExitStatus> {
    let mut child = Command::new(ESLOGGER)
        .arg("--format")
        .arg("json")
        .args(events)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
    let mut lines = BufReader::new(stdout).lines();
    let own_pid = std::process::id() as i32;
    let es_pid = child.id().map(|p| p as i32);
    let mut beat = Beat::new();

    while let Some(line) = lines.next_line().await? {
        if let Some(ev) = beat.due() {
            if tx.send(ev).await.is_err() {
                break;
            }
        }
        if let Some(s) = sampler {
            use std::io::Write;
            if std::time::Instant::now() < s.until {
                let _ = writeln!(s.out, "{line}");
            } else {
                let _ = s.out.flush();
                tracing::info!("raw eslogger sample complete");
                *sampler = None;
            }
        }
        beat.records += 1;
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            beat.unreadable += 1;
            continue;
        };
        // The kernel numbers every message it sends this client; a gap means
        // it dropped some because we (or eslogger) fell behind, e.g. because
        // something flooded the system to hide in the noise.
        if let Some(seq) = v["global_seq_num"].as_u64() {
            beat.saw_seq(seq);
        }
        // Drop ourselves, eslogger, and the helpers we spawn (lsof, nettop, plutil).
        let raw = &v["process"];
        let pid = raw["audit_token"]["pid"].as_i64().map(|p| p as i32);
        let ppid = raw["ppid"].as_i64().map(|p| p as i32);
        if pid == Some(own_pid) || pid == es_pid || ppid == Some(own_pid) {
            continue;
        }
        match normalize(&v) {
            Some(ev) => {
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
            // We only subscribe to types `normalize` maps, so this is a
            // shape we don't understand (e.g. a macOS update changed it).
            None => beat.unreadable += 1,
        }
    }
    Ok(child.wait().await?)
}

const FIRST_BEAT: Duration = Duration::from_secs(5);

/// Periodic `ok`/`degraded` report: record volume, and how many records we
/// couldn't read. A macOS update that changes eslogger's JSON shows up here
/// instead of as a silent "all clear".
struct Beat {
    last: std::time::Instant,
    /// Nothing reported yet since eslogger started.
    first: bool,
    records: u64,
    unreadable: u64,
    /// Messages the kernel dropped (gaps in `global_seq_num`).
    missed: u64,
    /// Kept across heartbeats; reset when eslogger restarts (new client).
    last_seq: Option<u64>,
}

impl Beat {
    fn new() -> Self {
        Self {
            last: std::time::Instant::now(),
            first: true,
            records: 0,
            unreadable: 0,
            missed: 0,
            last_seq: None,
        }
    }

    fn saw_seq(&mut self, seq: u64) {
        if let Some(prev) = self.last_seq {
            if seq > prev + 1 {
                self.missed += seq - prev - 1;
            }
        }
        if self.last_seq.is_none_or(|p| seq > p) {
            self.last_seq = Some(seq);
        }
    }

    fn due(&mut self) -> Option<Event> {
        // The first report comes early, once there's enough to judge, so the
        // page doesn't call a working sensor broken for another 30 s.
        let early = self.first && self.records >= 50;
        let elapsed = self.last.elapsed();
        if elapsed < if early { FIRST_BEAT } else { crate::HEARTBEAT } {
            return None;
        }
        let ev = beat_event(
            self.records,
            self.unreadable,
            self.missed,
            elapsed.as_secs(),
        );
        // A few seconds are too little to call it partly blind.
        if elapsed < crate::HEARTBEAT
            && !matches!(&ev.kind, EventKind::SensorHealth { status, .. } if status == "ok")
        {
            return None;
        }
        *self = Self {
            first: false,
            last_seq: self.last_seq,
            ..Self::new()
        };
        Some(ev)
    }
}

/// Many dropped events, or more than 5% unreadable (over a meaningful
/// sample), mean we're partly blind.
///
/// Some gaps are normal: a measured 30 s sample on macOS 26.5 had
/// ~6% of sequence numbers missing, in a steady ~14 every 2 s while the
/// system was calm (apparently messages eslogger itself doesn't print).
/// Real drops under a flood are much larger, so flag only when at least 300
/// are missing in a heartbeat and they're over a quarter of all messages.
fn beat_event(records: u64, unreadable: u64, missed: u64, secs: u64) -> Event {
    if missed >= 300 && missed * 4 > records + missed {
        return crate::health_event(
            Source::Es,
            "degraded",
            format!(
                "macOS dropped {missed} events in the last {secs} s because the system was too busy \
                 (heavy load, or something flooding it): activity in that window wasn't fully checked"
            ),
        );
    }
    if records >= 50 && unreadable * 20 > records {
        crate::health_event(
            Source::Es,
            "degraded",
            format!(
                "{unreadable} of {records} eslogger records couldn't be read: macOS may have changed eslogger's format, so some activity is not being checked"
            ),
        )
    } else {
        crate::health_event(
            Source::Es,
            "ok",
            format!(
                "{records} records in the last {secs} s ({missed} sequence numbers skipped, within normal)"
            ),
        )
    }
}

fn s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn process_ref(p: &Value) -> ProcessRef {
    ProcessRef {
        pid: p["audit_token"]["pid"].as_i64().unwrap_or(-1) as i32,
        pidversion: p["audit_token"]["pidversion"].as_u64().map(|x| x as u32),
        ppid: p["ppid"].as_i64().map(|x| x as i32),
        responsible_pid: p["responsible_audit_token"]["pid"]
            .as_i64()
            .map(|x| x as i32),
        exe: s(&p["executable"]["path"]),
        args: vec![],
        cwd: None,
        uid: p["audit_token"]["euid"].as_u64().map(|x| x as u32),
        signing_id: s(&p["signing_id"]),
        team_id: s(&p["team_id"]),
        is_platform_binary: p["is_platform_binary"].as_bool(),
    }
}

fn is_process(v: &Value) -> bool {
    v.get("audit_token").is_some()
}

/// `es_file_t` → path.
fn file_path(f: &Value) -> Option<String> {
    s(&f["path"])
}

/// Destination of create/rename: `{"existing_file": file}` or
/// `{"new_path": {"dir": file, "filename": "x"}}`.
fn destination(d: &Value) -> Option<String> {
    if let Some(f) = d.get("existing_file").filter(|f| !f.is_null()) {
        return file_path(f);
    }
    let np = d.get("new_path").filter(|n| !n.is_null())?;
    let dir = file_path(&np["dir"])?;
    let name = np["filename"].as_str()?;
    Some(format!("{}/{name}", dir.trim_end_matches('/')))
}

/// `file:///Users/a/Library/LaunchAgents/x%20y.plist` → `/Users/a/…/x y.plist`
fn url_to_path(u: &str) -> String {
    let p = u.strip_prefix("file://").unwrap_or(u);
    let b = p.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(&p[i + 1..i + 3], 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .trim_end_matches('/')
        .to_owned()
}

/// es_btm_item_type_t
fn btm_item_type(t: i64) -> &'static str {
    match t {
        0 => "user_item",
        1 => "app",
        2 => "login_item",
        3 => "launch_agent",
        4 => "launch_daemon",
        _ => "btm",
    }
}

/// Map one eslogger JSON record to an [`Event`]. Returns `None` for event
/// types we don't map and for records missing required fields.
pub fn normalize(v: &Value) -> Option<Event> {
    let mut process = process_ref(&v["process"]);
    let ev = &v["event"];
    let (name, body) = ev.as_object()?.iter().next()?;
    let kind = match name.as_str() {
        "exec" => {
            let mut child = process_ref(&body["target"]);
            child.args = body["args"]
                .as_array()
                .map(|a| a.iter().filter_map(s).collect())
                .unwrap_or_default();
            child.cwd = s(&body["cwd"]["path"]);
            let dyld_env = body["env"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|e| e.as_str())
                        .filter(|e| e.starts_with("DYLD_"))
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            EventKind::ProcessExec { child, dyld_env }
        }
        "fork" => EventKind::ProcessFork {
            child_pid: body["child"]["audit_token"]["pid"].as_i64()? as i32,
        },
        "exit" => EventKind::ProcessExit {
            status: body["stat"].as_i64().map(|x| x as i32),
        },
        "open" => {
            let fflag = body["fflag"].as_i64().unwrap_or(0);
            // FREAD = 1, FWRITE = 2
            let access = match (fflag & 1 != 0, fflag & 2 != 0) {
                (true, true) => FileAccess::ReadWrite,
                (false, true) => FileAccess::Write,
                _ => FileAccess::Read,
            };
            EventKind::FileOpen {
                path: file_path(&body["file"])?,
                access,
            }
        }
        "write" => EventKind::FileWrite {
            path: file_path(&body["target"])?,
        },
        "create" => EventKind::FileCreate {
            path: destination(&body["destination"])?,
        },
        "rename" => EventKind::FileRename {
            from: file_path(&body["source"])?,
            to: destination(&body["destination"])?,
        },
        "unlink" => EventKind::FileUnlink {
            path: file_path(&body["target"])?,
        },
        "tcc_modify" => {
            // The ES message's process is often tccd; the instigator (or the
            // responsible process) is who actually asked.
            for who in ["instigator", "responsible"] {
                if is_process(&body[who]) {
                    process = process_ref(&body[who]);
                    break;
                }
            }
            // es_tcc_authorization_right_t: 0 denied, 1 unknown, 2 allowed,
            // 3 limited, 4 add-modify-added, 5 session-pid, 6 learn-more.
            // es_tcc_event_type_t: 3 = delete.
            let right = body["right"].as_i64().unwrap_or(1);
            let deleted = body["update_type"].as_i64() == Some(3);
            EventKind::TccModify {
                service: s(&body["service"])?,
                client: s(&body["identity"]).unwrap_or_default(),
                granted: !deleted && matches!(right, 2..=5),
            }
        }
        "btm_launch_item_add" | "btm_launch_item_remove" => {
            if is_process(&body["instigator"]) {
                process = process_ref(&body["instigator"]);
            }
            let item = &body["item"];
            let pi = PersistenceItem {
                item_type: btm_item_type(item["item_type"].as_i64().unwrap_or(-1)).into(),
                path: item["item_url"].as_str().map(url_to_path),
                program: s(&body["executable_path"])
                    .or_else(|| item["app_url"].as_str().map(url_to_path)),
                label: None,
            };
            if name == "btm_launch_item_add" {
                EventKind::PersistenceAdded { item: pi }
            } else {
                EventKind::PersistenceRemoved { item: pi }
            }
        }
        "get_task" | "get_task_read" | "remote_thread_create" => EventKind::ProcessAccess {
            target_pid: body["target"]["audit_token"]["pid"].as_i64()? as i32,
            access: name.clone(),
        },
        "uipc_connect" => EventKind::LocalIpc {
            kind: "uipc".into(),
            path_or_service: file_path(&body["file"])?,
        },
        "xpc_connect" => EventKind::LocalIpc {
            kind: "xpc".into(),
            path_or_service: s(&body["service_name"])?,
        },
        "sudo" => EventKind::PrivilegeEscalation {
            method: match s(&body["command"]) {
                Some(c) => format!("sudo {c}"),
                None => "sudo".into(),
            },
            target_user: s(&body["to_username"]),
            success: body["success"].as_bool(),
        },
        "su" => EventKind::PrivilegeEscalation {
            method: "su".into(),
            target_user: s(&body["to_username"]),
            success: body["success"].as_bool(),
        },
        "authorization_petition" => {
            if is_process(&body["petitioner"]) {
                process = process_ref(&body["petitioner"]);
            }
            let rights: Vec<String> = body["rights"]
                .as_array()
                .map(|a| a.iter().filter_map(s).collect())
                .unwrap_or_default();
            EventKind::PrivilegeEscalation {
                method: format!("authorization {}", rights.join(",")),
                target_user: None,
                success: None,
            }
        }
        "xp_malware_detected" => EventKind::MalwareDetected {
            name: s(&body["malware_identifier"])?,
            path: s(&body["detected_path"]),
        },
        "screensharing_attach" => EventKind::ScreenSharing {
            attached: true,
            source: s(&body["source_address"]),
            viewer: s(&body["viewer_appleid"]).or_else(|| s(&body["authentication_username"])),
            success: body["success"].as_bool(),
        },
        "cs_invalidated" => EventKind::CodeSignatureInvalidated,
        _ => return None,
    };
    let ts = v["time"]
        .as_str()
        .and_then(parse_rfc3339_ms)
        .unwrap_or_else(now_ms);
    Some(Event {
        v: lk_schema::SCHEMA_VERSION,
        ts,
        source: Source::Es,
        process,
        kind,
        attribution: None,
    })
}

/// Parse eslogger's UTC timestamp (`2024-05-31T18:59:54.307409316Z`) to epoch ms.
/// Using the record's own time (not arrival time) keeps replays deterministic.
pub fn parse_rfc3339_ms(t: &str) -> Option<i64> {
    let t = t.strip_suffix('Z')?;
    let (date, time) = t.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let mut h = hms.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (hh, mm, ss) = (h.next()??, h.next()??, h.next()??);
    let ms: i64 = format!("{:0<3}", &frac[..frac.len().min(3)]).parse().ok()?;
    // days_from_civil (Howard Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(((days * 24 + hh) * 60 + mm) * 60_000 + ss * 1000 + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_flags_unreadable_records() {
        let status = |ev: Event| match ev.kind {
            EventKind::SensorHealth { status, .. } => status,
            _ => unreachable!(),
        };
        assert_eq!(status(beat_event(1000, 10, 0, 30)), "ok");
        assert_eq!(status(beat_event(1000, 80, 0, 30)), "degraded");
        assert_eq!(status(beat_event(10, 10, 0, 30)), "ok", "too few to judge");
        assert_eq!(
            status(beat_event(3000, 0, 210, 30)),
            "ok",
            "the normal ~6% gap"
        );
        assert_eq!(
            status(beat_event(3000, 0, 5000, 30)),
            "degraded",
            "flood drops"
        );
    }

    #[test]
    fn first_report_is_early_but_needs_evidence() {
        let ago = |s| std::time::Instant::now() - Duration::from_secs(s);
        let mut b = Beat::new();
        b.last = ago(6);
        b.records = 49;
        assert!(b.due().is_none(), "too few records to call it working");
        b.records = 50;
        assert!(b.due().is_some());
        b.last = ago(6);
        b.records = 50;
        assert!(b.due().is_none(), "then every 30 s");
        b.last = ago(31);
        assert!(b.due().is_some());
        // 3 of 50 unreadable in 6 s could be chance: wait for the full 30 s
        let mut b = Beat::new();
        (b.records, b.unreadable) = (50, 3);
        b.last = ago(6);
        assert!(b.due().is_none(), "too early for bad news");
        b.last = ago(31);
        let ev = b.due().expect("reported in full");
        assert!(matches!(ev.kind, EventKind::SensorHealth { status, .. } if status == "degraded"));
    }

    #[test]
    fn counts_sequence_gaps() {
        let mut b = Beat::new();
        for s in [1, 2, 3, 7, 8, 8, 10] {
            b.saw_seq(s);
        }
        assert_eq!(b.missed, 3 + 1);
        b.last = std::time::Instant::now() - crate::HEARTBEAT;
        b.due().unwrap();
        assert_eq!(
            (b.missed, b.last_seq),
            (0, Some(10)),
            "carried across beats"
        );
        b.saw_seq(11);
        assert_eq!(b.missed, 0);
    }

    fn norm(json: &str) -> Event {
        normalize(&serde_json::from_str(json).unwrap()).expect("normalizes")
    }

    const P: &str = r#""process":{"audit_token":{"pid":10},"executable":{"path":"/bin/x"}}"#;

    #[test]
    fn normalizes_open() {
        let ev = norm(
            r#"{"time":"2024-05-31T18:59:54.307409316Z",
                "process":{"audit_token":{"pid":10},"executable":{"path":"/bin/cat"}},
                "event":{"open":{"fflag":1,"file":{"path":"/Users/a/.ssh/id_rsa"}}}}"#,
        );
        assert_eq!(ev.process.pid, 10);
        assert_eq!(ev.ts, 1_717_181_994_307);
        assert!(matches!(ev.kind, EventKind::FileOpen { .. }));
    }

    #[test]
    fn normalizes_fork() {
        let ev = norm(&format!(
            r#"{{{P},"event":{{"fork":{{"child":{{"audit_token":{{"pid":11}}}}}}}}}}"#
        ));
        assert!(matches!(ev.kind, EventKind::ProcessFork { child_pid: 11 }));
    }

    #[test]
    fn exec_keeps_only_dyld_env() {
        let ev = norm(&format!(
            r#"{{{P},"event":{{"exec":{{"target":{{"audit_token":{{"pid":10}},"executable":{{"path":"/bin/y"}}}},
                "args":["y"],"env":["HOME=/Users/a","GITHUB_TOKEN=x","DYLD_INSERT_LIBRARIES=/tmp/a.dylib"]}}}}}}"#
        ));
        let EventKind::ProcessExec { dyld_env, .. } = ev.kind else {
            panic!()
        };
        assert_eq!(dyld_env, ["DYLD_INSERT_LIBRARIES=/tmp/a.dylib"]);
    }

    #[test]
    fn create_and_rename_destinations() {
        let ev = norm(&format!(
            r#"{{{P},"event":{{"create":{{"destination_type":1,"destination":{{"new_path":{{"dir":{{"path":"/Users/a/Library/LaunchAgents"}},"filename":"x.plist","mode":420}}}}}}}}}}"#
        ));
        assert!(
            matches!(ev.kind, EventKind::FileCreate { ref path } if path == "/Users/a/Library/LaunchAgents/x.plist")
        );
        let ev = norm(&format!(
            r#"{{{P},"event":{{"rename":{{"source":{{"path":"/tmp/x"}},"destination_type":0,"destination":{{"existing_file":{{"path":"/Users/a/.zshrc"}}}}}}}}}}"#
        ));
        assert!(matches!(ev.kind, EventKind::FileRename { ref to, .. } if to == "/Users/a/.zshrc"));
    }

    #[test]
    fn tcc_attributes_to_instigator() {
        let ev = norm(
            r#"{"process":{"audit_token":{"pid":300},"executable":{"path":"/System/tccd"}},
                "event":{"tcc_modify":{"service":"kTCCServiceAccessibility","identity":"com.x","identity_type":0,
                "update_type":1,"right":2,"reason":2,
                "instigator":{"audit_token":{"pid":77},"executable":{"path":"/Applications/X.app/Contents/MacOS/X"}}}}}"#,
        );
        assert_eq!(ev.process.pid, 77);
        assert!(matches!(
            ev.kind,
            EventKind::TccModify { granted: true, .. }
        ));
    }

    #[test]
    fn btm_item() {
        let ev = norm(&format!(
            r#"{{{P},"event":{{"btm_launch_item_add":{{"instigator":null,"app":null,
                "item":{{"item_type":3,"legacy":true,"managed":false,"uid":501,"item_url":"file:///Users/a/Library/LaunchAgents/com.x%20y.plist","app_url":null}},
                "executable_path":"/Users/a/.local/bin/x"}}}}}}"#
        ));
        let EventKind::PersistenceAdded { item } = ev.kind else {
            panic!()
        };
        assert_eq!(item.item_type, "launch_agent");
        assert_eq!(
            item.path.as_deref(),
            Some("/Users/a/Library/LaunchAgents/com.x y.plist")
        );
        assert_eq!(item.program.as_deref(), Some("/Users/a/.local/bin/x"));
    }

    #[test]
    fn misc_kinds() {
        let k = |e: &str| norm(&format!(r#"{{{P},"event":{e}}}"#)).kind;
        assert!(matches!(
            k(r#"{"get_task":{"target":{"audit_token":{"pid":5}},"type":0}}"#),
            EventKind::ProcessAccess { target_pid: 5, .. }
        ));
        assert!(matches!(
            k(
                r#"{"uipc_connect":{"file":{"path":"/tmp/s.sock"},"domain":1,"type":1,"protocol":0}}"#
            ),
            EventKind::LocalIpc { .. }
        ));
        assert!(matches!(
            k(r#"{"sudo":{"success":true,"to_username":"root","command":"/bin/ls"}}"#),
            EventKind::PrivilegeEscalation {
                success: Some(true),
                ..
            }
        ));
        assert!(matches!(
            k(r#"{"cs_invalidated":{}}"#),
            EventKind::CodeSignatureInvalidated
        ));
        assert!(matches!(
            k(r#"{"xp_malware_detected":{"malware_identifier":"X","detected_path":"/tmp/m"}}"#),
            EventKind::MalwareDetected { .. }
        ));
        assert!(normalize(
            &serde_json::from_str(&format!(r#"{{{P},"event":{{"mmap":{{}}}}}}"#)).unwrap()
        )
        .is_none());
    }

    #[test]
    fn parses_time() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2000-03-01T00:00:01.5Z"),
            Some(951_868_801_500)
        );
        assert_eq!(parse_rfc3339_ms("garbage"), None);
    }
}
