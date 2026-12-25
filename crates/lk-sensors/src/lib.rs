//! Sensors produce normalized [`lk_schema::Event`]s onto a channel.
//!
//! Every sensor is independent, restartable, and reports its own health via
//! `EventKind::SensorHealth`. See docs/ARCHITECTURE.md §4.

#![deny(unsafe_code)]

pub mod eslogger;
mod flows;
pub mod inventory;
pub mod names;
pub mod netpoll;
pub mod persistence;
pub mod secure;

pub use secure::write_private;

use lk_schema::Event;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub type EventTx = mpsc::Sender<Event>;

pub trait Sensor: Send + 'static {
    fn name(&self) -> &'static str;

    /// Static preconditions (root, FDA, binary present). Used by `leakky doctor`.
    fn check(&self) -> Vec<Check>;

    /// Start producing events. Must return promptly; work happens in the task.
    fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    /// Not satisfied, but only needed for some modes (e.g. root for `run`).
    Warn,
    /// Broken: Leakky cannot work on this machine until fixed.
    Fail,
    /// Not applicable / not implemented yet.
    Skip,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: CheckStatus,
    pub hint: Option<String>,
}

impl Check {
    pub fn new(name: impl Into<String>, status: CheckStatus, hint: Option<&str>) -> Self {
        Self {
            name: name.into(),
            status,
            hint: hint.map(str::to_owned),
        }
    }

    /// `ok` → Ok, otherwise `if_not` (Warn or Fail).
    pub fn cond(name: impl Into<String>, ok: bool, if_not: CheckStatus, hint: &str) -> Self {
        let status = if ok { CheckStatus::Ok } else { if_not };
        Self::new(name, status, (!ok).then_some(hint))
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Effective user id. The only `unsafe` in Leakky (the crate denies it
/// everywhere else; the other crates forbid it).
#[allow(unsafe_code)]
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

pub fn is_root() -> bool {
    euid() == 0
}

/// Permanently become `uid`/`gid` with no other groups. Root only.
///
/// Done here, not with `Command::uid/gid`: std clears the group list with
/// `setgroups(0, NULL)` before `setuid`, and on macOS the effective gid is
/// the first entry of that list, which the kernel then sets to 0. The child
/// ends up in group *wheel* (and the dashboard can't read its `_leakky`-group
/// DB). So: one explicit group, then gid, then
/// uid, then verify there's no way back.
#[allow(unsafe_code)]
pub fn drop_privileges(uid: u32, gid: u32) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if uid == 0 || gid == 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "refusing to 'drop' to root",
        ));
    }
    let groups = [gid as libc::gid_t];
    // SAFETY: plain syscalls on values we own; `groups` outlives the call.
    unsafe {
        if libc::setgroups(1, groups.as_ptr()) != 0 {
            return Err(Error::last_os_error());
        }
        if libc::setgid(gid as libc::gid_t) != 0 {
            return Err(Error::last_os_error());
        }
        if libc::setuid(uid as libc::uid_t) != 0 {
            return Err(Error::last_os_error());
        }
        let mut list = [0 as libc::gid_t; 64];
        let n = libc::getgroups(list.len() as libc::c_int, list.as_mut_ptr());
        let ok = libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
            && n >= 0
            && list[..n as usize].iter().all(|g| *g == gid)
            && libc::setuid(0) != 0; // must fail now
        if !ok {
            return Err(Error::other("privileges not fully dropped"));
        }
    }
    Ok(())
}

/// A `SensorHealth` event from `sensor` (see `leakky::health`). Status is
/// one of `ok`, `degraded`, `restarting`, `down`.
pub fn health_event(sensor: lk_schema::Source, status: &str, detail: impl Into<String>) -> Event {
    Event {
        v: lk_schema::SCHEMA_VERSION,
        ts: now_ms(),
        source: sensor,
        process: lk_schema::ProcessRef {
            pid: std::process::id() as i32,
            ..Default::default()
        },
        kind: lk_schema::EventKind::SensorHealth {
            sensor,
            status: status.into(),
            detail: Some(detail.into()),
        },
        attribution: None,
    }
}

/// How often each sensor sends an `ok` heartbeat while it's working.
pub const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(30);

/// Read a small file, unless it's an iCloud placeholder ("dataless": the
/// content was evicted to iCloud). Reading one makes macOS download it, and
/// that can block forever (e.g. a `.mcp.json` under an iCloud-synced
/// ~/Documents hangs the scan). We'd also rather not trigger downloads as root.
///
/// Also refuses files over [`MAX_READ`]: the daemon reads these as root, and
/// a watched program could write a multi-GB `~/.claude.json` to make it run
/// out of memory.
pub fn read_local(p: &std::path::Path) -> std::io::Result<Vec<u8>> {
    if is_dataless(p) {
        return Err(std::io::Error::other("iCloud placeholder (not downloaded)"));
    }
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK: opening a FIFO planted where a config file should be would
    // otherwise block forever (another way to blind a sensor).
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(p)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut buf = Vec::new();
    // `take` also covers a file that grows after the size check.
    f.take(MAX_READ + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_READ {
        return Err(std::io::Error::other(format!(
            "larger than {} MB: skipped",
            MAX_READ >> 20
        )));
    }
    Ok(buf)
}

/// Largest config file a sensor will read. Real ones are KBs to a few MB
/// (~/.claude.json grows with project history).
pub const MAX_READ: u64 = 64 << 20;

/// `SF_DATALESS`: the file's content lives in the cloud, not on disk.
pub fn is_dataless(p: &std::path::Path) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    std::fs::metadata(p).is_ok_and(|m| m.st_flags() & SF_DATALESS != 0)
}

/// uid of the person logged in at the screen (owner of /dev/console), if
/// it's a real user (at the login window it's root). With fast user
/// switching this follows whoever is at the screen.
pub fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console")
        .ok()
        .map(|m| m.uid())
        .filter(|u| *u >= 501)
}

/// Homes Leakky watches: by default only the logged-in user's (none at
/// the login window); with `all_users`, everyone's. Watching other people's
/// home folders on a shared Mac is surveillance they didn't agree to.
pub fn watched_homes(all_users: bool) -> Vec<std::path::PathBuf> {
    if all_users {
        return user_homes();
    }
    let Some(uid) = console_uid() else {
        return vec![];
    };
    use std::os::unix::fs::MetadataExt;
    user_homes()
        .into_iter()
        .filter(|h| std::fs::metadata(h).is_ok_and(|m| m.uid() == uid))
        .collect()
}

/// Whether a path belongs to the watched scope: anything outside /Users, or
/// inside one of the watched homes.
pub fn in_scope(path: &str, homes: &[std::path::PathBuf]) -> bool {
    !path.starts_with("/Users/")
        || homes.iter().any(|h| {
            path.strip_prefix(h.to_string_lossy().as_ref())
                .is_some_and(|rest| {
                    rest.is_empty() || rest.starts_with('/') || rest.starts_with('|')
                })
        })
}

/// Home directories of real users (`/Users/*` minus Shared and dot-dirs).
pub fn user_homes() -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir("/Users")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    p.is_dir() && !n.starts_with('.') && n != "Shared" && n != "Guest"
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Full Disk Access probe: the system TCC.db is only readable with FDA (and root).
pub fn has_full_disk_access() -> bool {
    std::fs::File::open("/Library/Application Support/com.apple.TCC/TCC.db").is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn read_local_refuses_fifos_and_huge_files() {
        let d = std::env::temp_dir().join(format!("lg-read-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let big = d.join("big.json");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(super::MAX_READ + 1).unwrap(); // sparse: no real disk use
        assert!(super::read_local(&big).is_err());
        f.set_len(10).unwrap();
        assert_eq!(super::read_local(&big).unwrap().len(), 10);
        // a FIFO would block a plain read forever
        let fifo = d.join("fifo.json");
        let ok = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success();
        if ok {
            let opened = std::sync::mpsc::channel();
            let p = fifo.clone();
            std::thread::spawn(move || opened.0.send(super::read_local(&p).is_err()));
            assert_eq!(
                opened.1.recv_timeout(std::time::Duration::from_secs(3)),
                Ok(true),
                "must not block on a FIFO"
            );
        }
        std::fs::remove_dir_all(d).ok();
    }
}

#[cfg(test)]
mod scope_tests {
    use super::in_scope;
    use std::path::PathBuf;

    #[test]
    fn scope_is_the_watched_homes_plus_system_paths() {
        let homes = [PathBuf::from("/Users/ana")];
        assert!(in_scope("/Library/LaunchDaemons/x.plist", &homes));
        assert!(in_scope("/Users/ana/.zshrc", &homes));
        assert!(in_scope(
            "/Users/ana/Library/Application Support/com.apple.TCC/TCC.db|kTCCServiceCamera|x",
            &homes
        ));
        assert!(!in_scope("/Users/bob/.zshrc", &homes));
        assert!(
            !in_scope("/Users/anabel/.zshrc", &homes),
            "prefix of another name"
        );
        assert!(!in_scope("/Users/ana/x", &[]), "nobody logged in");
    }
}
