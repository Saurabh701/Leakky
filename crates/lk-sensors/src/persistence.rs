//! `persist` sensor: snapshot diffs of persistence and permission state.
//! ARCHITECTURE §4.3.
//!
//! Every `interval` it fingerprints (mtime + size) the places code can make
//! itself start again or gain permissions, and emits:
//! - `persistence_added` for new **or modified** items, `persistence_removed`
//!   for deleted ones (launch agents/daemons, crontabs, shell rc files,
//!   authorized_keys, ssh/git/npm config);
//! - `tcc_modify` for rows added/changed/removed in the user and system
//!   TCC.db (covers macOS versions without the ES `tcc_modify` event).
//!
//! The snapshot is saved to `state_path`, so changes made while Leakky was
//! not running are reported at the next start. With no saved snapshot the
//! first scan is a silent baseline.
//!
//! The writer is unknown to a snapshot; ES `create`/`rename`/`open(write)`
//! events attribute the same change to a process. BTM login items come from
//! the ES `btm_launch_item_*` events.

use crate::{
    has_full_disk_access, in_scope, now_ms, watched_homes, Check, CheckStatus, EventTx, Sensor,
};
use lk_schema::{Event, EventKind, PersistenceItem, ProcessRef, Source};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::JoinHandle;

pub struct PersistenceSensor {
    pub interval: Duration,
    pub state_path: Option<PathBuf>,
    /// Watch every user's home, not just the logged-in user's.
    pub all_users: bool,
}

impl Default for PersistenceSensor {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            state_path: None,
            all_users: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// path → (fingerprint, item)
    pub files: BTreeMap<String, (String, Item)>,
    /// "db|service|client" → auth_value
    pub tcc: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub item_type: String,
    pub program: Option<String>,
    pub label: Option<String>,
}

const SYSTEM_DIRS: &[(&str, &str)] = &[
    ("/Library/LaunchAgents", "launch_agent"),
    ("/Library/LaunchDaemons", "launch_daemon"),
];

/// Per-user files, relative to the home dir.
const USER_FILES: &[(&str, &str)] = &[
    (".zshrc", "shell_rc"),
    (".zprofile", "shell_rc"),
    (".zshenv", "shell_rc"),
    (".zlogin", "shell_rc"),
    (".bashrc", "shell_rc"),
    (".bash_profile", "shell_rc"),
    (".profile", "shell_rc"),
    (".config/fish/config.fish", "shell_rc"),
    (".ssh/authorized_keys", "ssh_authorized_keys"),
    (".ssh/config", "ssh_config"),
    (".gitconfig", "git_config"),
    (".config/git/config", "git_config"),
    (".npmrc", "npmrc"),
];

fn fingerprint(p: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some(format!("{}.{}:{}", m.mtime(), m.mtime_nsec(), m.size()))
}

/// Label and program of a launchd plist (any format) via plutil.
fn plist_info(p: &Path) -> (Option<String>, Option<String>) {
    // Only regular, local, plist-sized files: a FIFO or a huge file planted
    // in LaunchAgents would hang plutil (and this sensor) or eat memory.
    let plain = std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() <= 4 << 20);
    if !plain || crate::is_dataless(p) {
        return (None, None);
    }
    let out = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(p)
        .output();
    let Some(out) = out.ok().filter(|o| o.status.success()) else {
        return (None, None);
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return (None, None);
    };
    let label = v["Label"].as_str().map(str::to_owned);
    let program = v["Program"]
        .as_str()
        .or_else(|| v["ProgramArguments"][0].as_str())
        .map(str::to_owned);
    (label, program)
}

fn tcc_rows(db: &Path, out: &mut BTreeMap<String, i64>) {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = rusqlite::Connection::open_with_flags(db, flags) else {
        return;
    };
    let Ok(mut st) = conn.prepare("SELECT service, client, auth_value FROM access") else {
        return;
    };
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    });
    if let Ok(rows) = rows {
        for (service, client, v) in rows.flatten() {
            out.insert(format!("{}|{service}|{client}", db.display()), v);
        }
    }
}

/// Take a snapshot. `prev` supplies plist details for unchanged files so we
/// only shell out to plutil for new/changed ones.
pub fn scan(prev: &Snapshot, homes: &[PathBuf]) -> Snapshot {
    let mut snap = Snapshot::default();
    let mut add = |path: &Path, item_type: &str, is_plist: bool| {
        let Some(fp) = fingerprint(path) else { return };
        let key = path.display().to_string();
        let item = match prev.files.get(&key) {
            Some((old_fp, item)) if *old_fp == fp => item.clone(),
            _ => {
                let (label, program) = if is_plist {
                    plist_info(path)
                } else {
                    (None, None)
                };
                Item {
                    item_type: item_type.into(),
                    program,
                    label,
                }
            }
        };
        snap.files.insert(key, (fp, item));
    };
    let mut plist_dirs: Vec<(PathBuf, &str)> = SYSTEM_DIRS
        .iter()
        .map(|(d, t)| (PathBuf::from(d), *t))
        .collect();
    for h in homes {
        plist_dirs.push((h.join("Library/LaunchAgents"), "launch_agent"));
    }
    for (dir, t) in &plist_dirs {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "plist") {
                    add(&p, t, true);
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/usr/lib/cron/tabs") {
        for e in rd.flatten() {
            add(&e.path(), "cron", false);
        }
    }
    add(Path::new("/etc/crontab"), "cron", false);
    for h in homes {
        for (rel, t) in USER_FILES {
            add(&h.join(rel), t, false);
        }
    }
    let mut dbs = vec![PathBuf::from(
        "/Library/Application Support/com.apple.TCC/TCC.db",
    )];
    dbs.extend(
        homes
            .iter()
            .map(|h| h.join("Library/Application Support/com.apple.TCC/TCC.db")),
    );
    for db in dbs.iter().filter(|d| d.exists()) {
        tcc_rows(db, &mut snap.tcc);
    }
    snap
}

/// Differences between two snapshots, as event kinds.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<EventKind> {
    let mut out = vec![];
    let pi = |path: &str, i: &Item| PersistenceItem {
        item_type: i.item_type.clone(),
        path: Some(path.to_owned()),
        program: i.program.clone(),
        label: i.label.clone(),
    };
    for (path, (fp, item)) in &new.files {
        match old.files.get(path) {
            Some((ofp, _)) if ofp == fp => {}
            _ => out.push(EventKind::PersistenceAdded {
                item: pi(path, item),
            }),
        }
    }
    for (path, (_, item)) in &old.files {
        if !new.files.contains_key(path) {
            out.push(EventKind::PersistenceRemoved {
                item: pi(path, item),
            });
        }
    }
    let split = |k: &str| {
        let mut it = k.splitn(3, '|').skip(1);
        (
            it.next().unwrap_or("").to_owned(),
            it.next().unwrap_or("").to_owned(),
        )
    };
    // auth_value: 0 denied, 1 unknown, 2 allowed, 3 limited
    for (k, v) in &new.tcc {
        if old.tcc.get(k) != Some(v) {
            let (service, client) = split(k);
            out.push(EventKind::TccModify {
                service,
                client,
                granted: *v >= 2,
            });
        }
    }
    for k in old.tcc.keys().filter(|k| !new.tcc.contains_key(*k)) {
        let (service, client) = split(k);
        out.push(EventKind::TccModify {
            service,
            client,
            granted: false,
        });
    }
    out
}

fn load(p: &Path) -> Option<Snapshot> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

fn save(p: &Path, s: &Snapshot) {
    if let Ok(b) = serde_json::to_vec(s) {
        let _ = crate::write_private(p, &b);
    }
}

fn carry_out_of_scope(old: &Snapshot, new: &mut Snapshot, homes: &[PathBuf]) {
    for (k, v) in &old.files {
        if !in_scope(k, homes) {
            new.files.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    for (k, v) in &old.tcc {
        if !in_scope(k, homes) {
            new.tcc.entry(k.clone()).or_insert(*v);
        }
    }
}

impl Sensor for PersistenceSensor {
    fn name(&self) -> &'static str {
        "persist"
    }

    fn check(&self) -> Vec<Check> {
        vec![Check::cond(
            "persist can read TCC.db",
            has_full_disk_access(),
            CheckStatus::Warn,
            "TCC.db diffs need Full Disk Access (other persistence checks still run)",
        )]
    }

    fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
        tokio::spawn(async move {
            let state = self.state_path.clone();
            let mut prev: Option<Snapshot> = state.as_deref().and_then(load);
            let mut tick = tokio::time::interval(self.interval);
            loop {
                tick.tick().await;
                let base = prev.clone().unwrap_or_default();
                let homes = watched_homes(self.all_users);
                let h2 = homes.clone();
                let mut snap = tokio::task::spawn_blocking(move || scan(&base, &h2)).await?;
                // Entries outside the watched homes (another user, or the same
                // user while logged out) are carried over untouched, so they
                // neither vanish nor reappear as "changes" when scope moves.
                if let Some(old) = &prev {
                    carry_out_of_scope(old, &mut snap, &homes);
                }
                if let Some(old) = &prev {
                    for kind in diff(old, &snap) {
                        let ev = Event {
                            v: lk_schema::SCHEMA_VERSION,
                            ts: now_ms(),
                            source: Source::Persist,
                            // The snapshot can't know who made the change.
                            process: ProcessRef {
                                pid: std::process::id() as i32,
                                ..Default::default()
                            },
                            kind,
                            attribution: None,
                        };
                        if tx.send(ev).await.is_err() {
                            return Ok(());
                        }
                    }
                } else {
                    tracing::info!(
                        files = snap.files.len(),
                        tcc_rows = snap.tcc.len(),
                        "persist: baseline snapshot taken"
                    );
                }
                let beat = if snap.tcc.is_empty() {
                    crate::health_event(
                        Source::Persist,
                        "degraded",
                        "can't read the permissions database (TCC.db): Full Disk Access may be missing, so permission grants aren't being watched",
                    )
                } else {
                    crate::health_event(
                        Source::Persist,
                        "ok",
                        format!(
                            "{} startup/config files and {} permission grants watched",
                            snap.files.len(),
                            snap.tcc.len()
                        ),
                    )
                };
                if tx.send(beat).await.is_err() {
                    return Ok(());
                }
                if prev.as_ref() != Some(&snap) {
                    if let Some(p) = &state {
                        save(p, &snap);
                    }
                }
                prev = Some(snap);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_added_modified_removed_and_tcc() {
        let item = |t: &str| Item {
            item_type: t.into(),
            program: None,
            label: None,
        };
        let mut old = Snapshot::default();
        old.files
            .insert("/u/.zshrc".into(), ("1:10".into(), item("shell_rc")));
        old.files
            .insert("/u/gone.plist".into(), ("1:1".into(), item("launch_agent")));
        old.tcc.insert("/db|kTCCServiceCamera|com.a".into(), 2);
        let mut new = Snapshot::default();
        new.files
            .insert("/u/.zshrc".into(), ("2:12".into(), item("shell_rc")));
        new.files
            .insert("/u/new.plist".into(), ("1:1".into(), item("launch_agent")));
        new.tcc
            .insert("/db|kTCCServiceAccessibility|com.b".into(), 2);
        let d = diff(&old, &new);
        let added = d
            .iter()
            .filter(|k| matches!(k, EventKind::PersistenceAdded { .. }))
            .count();
        let removed = d
            .iter()
            .filter(|k| matches!(k, EventKind::PersistenceRemoved { .. }))
            .count();
        assert_eq!((added, removed), (2, 1));
        assert!(d.iter().any(|k| matches!(k, EventKind::TccModify { service, granted: true, .. } if service == "kTCCServiceAccessibility")));
        assert!(d.iter().any(|k| matches!(k, EventKind::TccModify { service, granted: false, .. } if service == "kTCCServiceCamera")));
        assert!(diff(&new, &new).is_empty());
    }

    #[test]
    #[cfg(target_os = "macos")] // read with the real plutil
    fn scan_reads_real_launch_agent() {
        let dir = std::env::temp_dir().join(format!("lg-persist-{}", std::process::id()));
        let la = dir.join("Library/LaunchAgents");
        std::fs::create_dir_all(&la).unwrap();
        std::fs::write(
            la.join("com.test.x.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.test.x</string><key>ProgramArguments</key><array><string>/tmp/payload</string></array></dict></plist>"#,
        )
        .unwrap();
        let snap = scan(&Snapshot::default(), std::slice::from_ref(&dir));
        std::fs::remove_dir_all(&dir).ok();
        let (_, item) = snap
            .files
            .iter()
            .find(|(k, _)| k.ends_with("com.test.x.plist"))
            .unwrap()
            .1
            .clone();
        assert_eq!(item.label.as_deref(), Some("com.test.x"));
        assert_eq!(item.program.as_deref(), Some("/tmp/payload"));
    }
}
