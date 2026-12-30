//! `kernel` sensor (Linux): programs starting and ending, and files being
//! opened, created, renamed and deleted, seen by a small eBPF program
//! (bpf/leakky.bpf.c). Needs root and kernel 5.17+ with BTF.
//!
//! The kernel side sends small records. This file joins them into events: a
//! program start comes as four records, and a delete or rename counts only
//! once the kernel has said that it worked.
//!
//! Only the loading at the end needs Linux, so the rest is tested everywhere.

use lk_schema::{Event, EventKind, FileAccess, ProcessRef, Source, TsMs};
use std::collections::HashMap;

// `enum kind` in bpf/leakky.bpf.c
const EXEC: u32 = 1;
const ARGS: u32 = 2;
const ENV: u32 = 3;
const CWD: u32 = 4;
const FORK: u32 = 5;
const EXIT: u32 = 6;
const OPEN: u32 = 7;
const UNLINK: u32 = 8;
const RENAME_FROM: u32 = 9;
const RENAME_TO: u32 = 10;
const LINK: u32 = 11;
const SYMLINK: u32 = 12;
const RESULT: u32 = 13;

const TRUNCATED: u32 = 1;
const HEADER: usize = 40;
/// More half-finished records than this means their endings were lost.
const MAX_WAITING: usize = 4096;
/// Longest command line read back from /proc.
const MAX_ARGS: u64 = 256 << 10;

/// `struct rec`, without its payload.
#[derive(Debug, Clone, Copy)]
struct Header {
    ts: u64,
    kind: u32,
    tid: u32,
    pid: i32,
    ppid: i32,
    start: u32,
    uid: u32,
    aux: i32,
    flags: u32,
}

impl Header {
    fn parse(b: &[u8]) -> Option<(Self, &[u8])> {
        if b.len() < HEADER {
            return None;
        }
        let u = |at: usize| u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let ts = u64::from_ne_bytes(b[..8].try_into().ok()?);
        Some((
            Self {
                ts,
                kind: u(8),
                tid: u(12),
                pid: u(16) as i32,
                ppid: u(20) as i32,
                start: u(24),
                uid: u(28),
                aux: u(32) as i32,
                flags: u(36),
            },
            &b[HEADER..],
        ))
    }

    fn truncated(&self) -> bool {
        self.flags & TRUNCATED != 0
    }
}

/// A path's names, last one first, each ending in a zero byte → the path.
/// `cut`: its beginning is missing, which is shown as "/…".
fn path(names: &[u8], cut: bool) -> String {
    let mut out = String::from(if cut { "/…" } else { "" });
    let names = names.strip_suffix(&[0]).unwrap_or(names);
    if !names.is_empty() {
        for n in names.split(|b| *b == 0).rev() {
            out.push('/');
            out.push_str(&String::from_utf8_lossy(n));
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn strings(b: &[u8]) -> Vec<String> {
    let b = b.strip_suffix(&[0]).unwrap_or(b);
    if b.is_empty() {
        return vec![];
    }
    b.split(|b| *b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Only what can slip code into a program: the rest may hold secrets.
fn injected(env: &[u8]) -> Vec<String> {
    env.split(|b| *b == 0)
        .filter(|e| e.starts_with(b"LD_PRELOAD=") || e.starts_with(b"LD_AUDIT="))
        .map(|e| String::from_utf8_lossy(e).into_owned())
        .collect()
}

/// A program's file in /proc, for what didn't fit in a record. It's gone if
/// the program has already ended.
fn from_proc(pid: i32, file: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut b = vec![];
    std::fs::File::open(format!("/proc/{pid}/{file}"))
        .ok()?
        .take(MAX_ARGS)
        .read_to_end(&mut b)
        .ok()?;
    (!b.is_empty()).then_some(b)
}

/// The parts of a program start that arrive before its path.
#[derive(Default)]
struct Start {
    args: Vec<String>,
    env: Vec<String>,
    cwd: Option<String>,
}

/// Joins records into events.
pub struct Joiner {
    /// Leakky's own pid. The kernel side leaves it out; this leaves out the
    /// helpers it starts.
    own: i32,
    /// Wall-clock time when the computer started, for the records' times.
    boot_ms: TsMs,
    /// Which program each process runs.
    exes: HashMap<i32, String>,
    starting: HashMap<u32, Start>,
    /// By thread: a change that the kernel hasn't confirmed yet.
    waiting: HashMap<u32, Event>,
    pub records: u64,
    pub unreadable: u64,
}

impl Joiner {
    pub fn new(own: i32, boot_ms: TsMs, running: &[ProcessRef]) -> Self {
        Self {
            own,
            boot_ms,
            exes: running
                .iter()
                .filter_map(|p| Some((p.pid, p.exe.clone()?)))
                .collect(),
            starting: HashMap::new(),
            waiting: HashMap::new(),
            records: 0,
            unreadable: 0,
        }
    }

    pub fn set_boot(&mut self, boot_ms: TsMs) {
        self.boot_ms = boot_ms;
    }

    /// Events completed by one record: none, one, or two (a new file is both
    /// created and opened).
    pub fn add(&mut self, record: &[u8]) -> Vec<Event> {
        self.records += 1;
        let Some((h, data)) = Header::parse(record) else {
            self.unreadable += 1;
            return vec![];
        };
        if self.starting.len() > MAX_WAITING {
            self.starting.clear();
        }
        if self.waiting.len() > MAX_WAITING {
            self.waiting.clear();
        }
        let kind = match h.kind {
            ARGS => {
                let more = h.truncated().then(|| from_proc(h.pid, "cmdline")).flatten();
                // The first record of a start: forget any unfinished one.
                self.starting.insert(
                    h.tid,
                    Start {
                        args: strings(more.as_deref().unwrap_or(data)),
                        ..Default::default()
                    },
                );
                return vec![];
            }
            ENV => {
                let more = h.truncated().then(|| from_proc(h.pid, "environ")).flatten();
                self.starting.entry(h.tid).or_default().env =
                    injected(more.as_deref().unwrap_or(data));
                return vec![];
            }
            CWD => {
                self.starting.entry(h.tid).or_default().cwd = Some(path(data, h.truncated()));
                return vec![];
            }
            EXEC => {
                let s = self.starting.remove(&h.tid).unwrap_or_default();
                let exe = path(data, h.truncated());
                let mut child = self.process(&h);
                child.exe = Some(exe.clone());
                child.args = s.args;
                child.cwd = s.cwd;
                let ev = self.event(
                    &h,
                    EventKind::ProcessExec {
                        child,
                        dyld_env: s.env,
                    },
                );
                self.exes.insert(h.pid, exe);
                return self.unless_ours(&h, ev);
            }
            FORK => {
                if let Some(exe) = self.exes.get(&h.pid).cloned() {
                    self.exes.insert(h.aux, exe);
                }
                EventKind::ProcessFork { child_pid: h.aux }
            }
            EXIT => {
                let ev = self.event(
                    &h,
                    EventKind::ProcessExit {
                        status: Some(h.aux),
                    },
                );
                self.exes.remove(&h.pid);
                self.starting.remove(&h.tid);
                self.waiting.remove(&h.tid);
                return self.unless_ours(&h, ev);
            }
            OPEN => {
                let path = path(data, h.truncated());
                let mut out = vec![];
                if h.aux & 4 != 0 {
                    let ev = self.event(&h, EventKind::FileCreate { path: path.clone() });
                    out.extend(self.unless_ours(&h, ev));
                }
                let access = match h.aux & 3 {
                    3 => FileAccess::ReadWrite,
                    2 => FileAccess::Write,
                    _ => FileAccess::Read,
                };
                let ev = self.event(&h, EventKind::FileOpen { path, access });
                out.extend(self.unless_ours(&h, ev));
                return out;
            }
            UNLINK | LINK | SYMLINK | RENAME_FROM => {
                let path = path(data, h.truncated());
                let kind = match h.kind {
                    UNLINK => EventKind::FileUnlink { path },
                    RENAME_FROM => EventKind::FileRename {
                        from: path,
                        to: String::new(),
                    },
                    _ => EventKind::FileCreate { path },
                };
                let ev = self.event(&h, kind);
                self.waiting.insert(h.tid, ev);
                return vec![];
            }
            RENAME_TO => {
                if let Some(Event {
                    kind: EventKind::FileRename { to, .. },
                    ..
                }) = self.waiting.get_mut(&h.tid)
                {
                    *to = path(data, h.truncated());
                }
                return vec![];
            }
            RESULT => {
                return match self.waiting.remove(&h.tid) {
                    Some(ev) if h.aux == 0 => self.unless_ours(&h, ev),
                    _ => vec![],
                }
            }
            _ => {
                self.unreadable += 1;
                return vec![];
            }
        };
        let ev = self.event(&h, kind);
        self.unless_ours(&h, ev)
    }

    fn unless_ours(&self, h: &Header, ev: Event) -> Vec<Event> {
        if h.pid == self.own || h.ppid == self.own {
            vec![]
        } else {
            vec![ev]
        }
    }

    fn process(&self, h: &Header) -> ProcessRef {
        ProcessRef {
            pid: h.pid,
            pidversion: Some(h.start),
            ppid: Some(h.ppid),
            exe: self.exes.get(&h.pid).cloned(),
            uid: Some(h.uid),
            ..Default::default()
        }
    }

    fn event(&self, h: &Header, kind: EventKind) -> Event {
        Event {
            v: lk_schema::SCHEMA_VERSION,
            ts: self.boot_ms + (h.ts / 1_000_000) as i64,
            source: Source::Kernel,
            process: self.process(h),
            kind,
            attribution: None,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
/// What to report every so often: `lost` records didn't fit in the buffer.
fn beat(records: u64, unreadable: u64, lost: u64, secs: u64) -> Event {
    let (status, detail) = if lost > 0 {
        (
            "degraded",
            format!(
                "{lost} records were lost in the last {secs} s because the computer was too busy \
                 (heavy load, or something flooding it): activity in that window wasn't fully checked"
            ),
        )
    } else if unreadable > 0 {
        (
            "degraded",
            format!("{unreadable} of {records} records couldn't be read"),
        )
    } else {
        ("ok", format!("{records} records in the last {secs} s"))
    };
    crate::health_event(Source::Kernel, status, detail)
}

#[cfg(any(target_os = "linux", test))]
/// Wall-clock time when the computer started. `uptime` is /proc/uptime,
/// which counts time asleep, as the records' clock does.
fn boot_time(uptime: &str, now: TsMs) -> Option<TsMs> {
    let secs: f64 = uptime.split_whitespace().next()?.parse().ok()?;
    Some(now - (secs * 1000.0) as i64)
}

/// The programs running now, from `proc` (/proc).
pub fn processes(proc: &std::path::Path) -> Vec<ProcessRef> {
    let Ok(dir) = std::fs::read_dir(proc) else {
        return vec![];
    };
    let link = |p: std::path::PathBuf| {
        let l = std::fs::read_link(p).ok()?.to_string_lossy().into_owned();
        Some(l.strip_suffix(" (deleted)").unwrap_or(&l).to_owned())
    };
    dir.flatten()
        .filter_map(|e| {
            let pid: i32 = e.file_name().to_str()?.parse().ok()?;
            let status = std::fs::read_to_string(e.path().join("status")).ok()?;
            let field = |name: &str, n: usize| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix(name))?
                    .split_whitespace()
                    .nth(n)?
                    .parse()
                    .ok()
            };
            Some(ProcessRef {
                pid,
                ppid: field("PPid:", 0).map(|p| p as i32),
                uid: field("Uid:", 1), // the effective one
                exe: link(e.path().join("exe")),
                cwd: link(e.path().join("cwd")),
                args: std::fs::read(e.path().join("cmdline"))
                    .map(|b| strings(&b))
                    .unwrap_or_default(),
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
/// The kernel explains a refused program step by step, in thousands of lines:
/// keep what was refused, and the last few lines.
fn short(error: &str) -> String {
    let Some((what, log)) = error.split_once("Verifier output:") else {
        return error.to_owned();
    };
    let lines: Vec<&str> = log
        .lines()
        .take_while(|l| !l.starts_with("verification time") && !l.starts_with("processed "))
        .filter(|l| !l.trim().is_empty())
        .collect();
    let last = &lines[lines.len().saturating_sub(4)..];
    format!("{what}{}", last.join(" | "))
}

#[cfg(any(target_os = "linux", test))]
/// `6.8.0-155-generic` → (6, 8)
fn version(release: &str) -> Option<(u32, u32)> {
    let mut n = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|x| x.parse().ok());
    Some((n.next()??, n.next()??))
}

#[cfg(target_os = "linux")]
pub use live::KernelSensor;

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::{is_root, now_ms, Check, CheckStatus, EventTx, Sensor, HEARTBEAT};
    use anyhow::Context;
    use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
    use aya::programs::{BtfTracePoint, FEntry, FExit};
    use aya::{Btf, Ebpf};
    use std::time::{Duration, Instant};
    use tokio::io::unix::AsyncFd;
    use tokio::task::JoinHandle;

    static PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/leakky.bpf.o"));
    const BTF: &str = "/sys/kernel/btf/vmlinux";

    pub struct KernelSensor;

    struct Loaded {
        /// Watching stops when this is dropped.
        _ebpf: Ebpf,
        events: AsyncFd<RingBuf<MapData>>,
        lost: PerCpuArray<MapData, u64>,
    }

    fn load() -> anyhow::Result<Loaded> {
        let mut ebpf = Ebpf::load(PROGRAM).context("loading the kernel part")?;
        let btf = Btf::from_sys_fs().context("reading the kernel's type information")?;
        let mut own: Array<_, u32> = Array::try_from(ebpf.map_mut("OWN").context("no OWN map")?)?;
        own.set(0, std::process::id(), 0)?;
        for (program, hook) in [
            ("on_exec", "sched_process_exec"),
            ("on_fork", "sched_process_fork"),
            ("on_exit", "sched_process_exit"),
        ] {
            let p: &mut BtfTracePoint = ebpf.program_mut(program).context(program)?.try_into()?;
            p.load(hook, &btf).with_context(|| hook.to_owned())?;
            p.attach().with_context(|| hook.to_owned())?;
        }
        // The results first: a change must never wait for one that can't come.
        for (program, hook) in [
            ("unlinked", "vfs_unlink"),
            ("renamed", "vfs_rename"),
            ("linked", "vfs_link"),
            ("symlinked", "vfs_symlink"),
        ] {
            let p: &mut FExit = ebpf.program_mut(program).context(program)?.try_into()?;
            p.load(hook, &btf).with_context(|| hook.to_owned())?;
            p.attach().with_context(|| hook.to_owned())?;
        }
        for (program, hook) in [
            ("on_unlink", "security_path_unlink"),
            ("on_rename", "security_path_rename"),
            ("on_link", "security_path_link"),
            ("on_symlink", "security_path_symlink"),
            ("on_open", "security_file_open"),
        ] {
            let p: &mut FEntry = ebpf.program_mut(program).context(program)?.try_into()?;
            p.load(hook, &btf).with_context(|| hook.to_owned())?;
            p.attach().with_context(|| hook.to_owned())?;
        }
        let events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
        let lost = PerCpuArray::try_from(ebpf.take_map("LOST").context("no LOST map")?)?;
        // SAFETY: the ring buffer keeps its file open, and returns the same
        // one, for as long as it exists; `AsyncFd` owns it from here on.
        #[allow(unsafe_code)]
        let events = unsafe { AsyncFd::register(events)? };
        Ok(Loaded {
            events,
            lost,
            _ebpf: ebpf,
        })
    }

    fn boot_now() -> TsMs {
        std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|u| boot_time(&u, now_ms()))
            .unwrap_or(0)
    }

    impl Sensor for KernelSensor {
        fn name(&self) -> &'static str {
            "kernel"
        }

        fn check(&self) -> Vec<Check> {
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
            let locked = std::fs::read_to_string("/sys/kernel/security/lockdown")
                .is_ok_and(|s| s.contains("[confidentiality]"));
            vec![
                Check::cond(
                    format!("kernel {}", release.trim()),
                    version(&release).is_some_and(|v| v >= (5, 17)),
                    CheckStatus::Fail,
                    "Leakky needs Linux 5.17 or newer (Ubuntu 24.04, Debian 12)",
                ),
                Check::cond(
                    "kernel type information",
                    std::path::Path::new(BTF).exists(),
                    CheckStatus::Fail,
                    "this kernel was built without BTF, which Leakky needs",
                ),
                Check::cond(
                    "kernel lockdown",
                    !locked,
                    CheckStatus::Fail,
                    "lockdown is set to confidentiality, which stops programs watching the system",
                ),
                Check::cond(
                    "running as root",
                    is_root(),
                    CheckStatus::Warn,
                    "needed for `leakky run`: use sudo",
                ),
            ]
        }

        fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async move {
                let mut l = load().map_err(|e| anyhow::anyhow!(short(&format!("{e:#}"))))?;
                let mut joiner = Joiner::new(
                    std::process::id() as i32,
                    boot_now(),
                    &processes(std::path::Path::new("/proc")),
                );
                let mut lost_before = 0;
                let mut since = Instant::now();
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.tick().await;
                let mut first = true;
                loop {
                    tokio::select! {
                        guard = l.events.readable_mut() => {
                            let mut guard = guard?;
                            // In turns, so a flood can't hold up the report below.
                            let mut empty = false;
                            for _ in 0..2048 {
                                let events = match guard.get_inner_mut().next() {
                                    Some(record) => joiner.add(&record),
                                    None => { empty = true; break }
                                };
                                for ev in events {
                                    if tx.send(ev).await.is_err() {
                                        return Ok(());
                                    }
                                }
                            }
                            if empty {
                                guard.clear_ready();
                            }
                        }
                        _ = tick.tick() => {
                            if !first && since.elapsed() < HEARTBEAT {
                                continue;
                            }
                            first = false;
                            let lost: u64 = l.lost.get(&0, 0)?.iter().sum();
                            let ev = beat(joiner.records, joiner.unreadable, lost - lost_before, since.elapsed().as_secs());
                            lost_before = lost;
                            joiner.records = 0;
                            joiner.unreadable = 0;
                            // The clock may have been set since.
                            joiner.set_boot(boot_now());
                            since = Instant::now();
                            if tx.send(ev).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u32 = 70;

    fn rec(kind: u32, pid: i32, aux: i32, flags: u32, data: &[u8]) -> Vec<u8> {
        let mut b = 5_000_000u64.to_ne_bytes().to_vec();
        for x in [kind, T, pid as u32, 9, 1, 1000, aux as u32, flags] {
            b.extend(x.to_ne_bytes());
        }
        b.extend(data);
        b
    }

    fn joiner() -> Joiner {
        let bash = ProcessRef {
            pid: 70,
            exe: Some("/usr/bin/bash".into()),
            ..Default::default()
        };
        Joiner::new(1, 1_000_000, &[bash])
    }

    #[test]
    fn a_program_start_is_put_together() {
        let mut j = joiner();
        assert!(j.add(&rec(ARGS, 70, 0, 0, b"cat\0a b\0\0")).is_empty());
        let env = b"HOME=/x\0GITHUB_TOKEN=s3cret\0LD_PRELOAD=/tmp/x.so\0";
        assert!(j.add(&rec(ENV, 70, 0, 0, env)).is_empty());
        assert!(j.add(&rec(CWD, 70, 0, 0, b"dev\0home\0")).is_empty());
        let ev = j.add(&rec(EXEC, 70, 0, 0, b"cat\0bin\0usr\0")).remove(0);
        assert_eq!(ev.ts, 1_000_005);
        assert_eq!(ev.process.exe.as_deref(), Some("/usr/bin/bash"), "before");
        assert!(!serde_json::to_string(&ev).unwrap().contains("s3cret"));
        let EventKind::ProcessExec { child, dyld_env } = ev.kind else {
            panic!()
        };
        assert_eq!(child.exe.as_deref(), Some("/usr/bin/cat"));
        assert_eq!(child.args, ["cat", "a b", ""]);
        assert_eq!(child.cwd.as_deref(), Some("/home/dev"));
        assert_eq!((child.uid, child.ppid), (Some(1000), Some(9)));
        assert_eq!(dyld_env, ["LD_PRELOAD=/tmp/x.so"]);
        // what it does next is credited to the new program
        let ev = j.add(&rec(OPEN, 70, 1, 0, b"f\0")).remove(0);
        assert_eq!(ev.process.exe.as_deref(), Some("/usr/bin/cat"));
    }

    #[test]
    fn opens_and_new_files() {
        let mut j = joiner();
        let kinds = |v: Vec<Event>| -> Vec<String> {
            v.iter()
                .map(|e| serde_json::to_string(&e.kind).unwrap())
                .collect()
        };
        let key = b"id_rsa\0.ssh\0dev\0home\0";
        assert_eq!(
            kinds(j.add(&rec(OPEN, 70, 1, 0, key))),
            [r#"{"type":"file_open","path":"/home/dev/.ssh/id_rsa","access":"read"}"#]
        );
        assert_eq!(
            kinds(j.add(&rec(OPEN, 70, 6, 0, b"x\0tmp\0"))),
            [
                r#"{"type":"file_create","path":"/tmp/x"}"#,
                r#"{"type":"file_open","path":"/tmp/x","access":"write"}"#
            ]
        );
    }

    #[test]
    fn a_change_counts_only_if_it_worked() {
        let mut j = joiner();
        assert!(j.add(&rec(UNLINK, 70, 0, 0, b"a\0")).is_empty());
        assert!(j.add(&rec(RESULT, 70, -13, 0, b"")).is_empty(), "refused");
        assert!(j.add(&rec(RESULT, 70, 0, 0, b"")).is_empty(), "of what?");
        j.add(&rec(RENAME_FROM, 70, 0, 0, b"a\0tmp\0"));
        j.add(&rec(RENAME_TO, 70, 0, 0, b"b\0etc\0"));
        let ev = j.add(&rec(RESULT, 70, 0, 0, b"")).remove(0);
        assert!(
            matches!(ev.kind, EventKind::FileRename { from, to } if from == "/tmp/a" && to == "/etc/b")
        );
    }

    #[test]
    fn leakky_and_its_helpers_are_left_out() {
        let mut j = Joiner::new(9, 0, &[]); // the records' parent is 9
        assert!(j.add(&rec(OPEN, 70, 1, 0, b"a\0")).is_empty());
        assert!(j.add(&rec(EXEC, 70, 0, 0, b"id\0")).is_empty());
    }

    #[test]
    fn odd_records_do_no_harm() {
        let mut j = joiner();
        for b in [&b""[..], &[1; 39], &rec(99, 70, 0, 0, b"x")] {
            assert!(j.add(b).is_empty());
        }
        assert_eq!((j.records, j.unreadable), (3, 3));
        assert_eq!(path(b"", false), "/");
        assert_eq!(path(b"b\0a\0", true), "/…/a/b", "the beginning is missing");
        assert_eq!(path(b"\xff\0a\0", false), "/a/\u{fffd}");
        // endings that never come don't pile up
        for tid in 0..3 * MAX_WAITING as u32 {
            let mut r = rec(UNLINK, 70, 0, 0, b"a\0");
            r[12..16].copy_from_slice(&tid.to_ne_bytes());
            j.add(&r);
        }
        assert!(j.waiting.len() <= MAX_WAITING + 1);
    }

    #[test]
    fn small_parsers() {
        assert_eq!(version("6.8.0-155-generic\n"), Some((6, 8)));
        assert_eq!(version("5.10-x"), Some((5, 10)));
        assert_eq!(version("odd"), None);
        let long = format!(
            "x failed. Verifier output: {}\nR1 invalid\n",
            "a\n".repeat(9999)
        );
        assert_eq!(short(&long), "x failed. a | a | a | R1 invalid");
        assert_eq!(short("plain"), "plain");
        assert_eq!(boot_time("12.50 99.0\n", 100_000), Some(87_500));
        assert!(
            matches!(beat(10, 0, 3, 30).kind, EventKind::SensorHealth { status, .. } if status == "degraded")
        );
        assert!(
            matches!(beat(10, 0, 0, 30).kind, EventKind::SensorHealth { status, .. } if status == "ok")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn finds_this_program_running() {
        let me = std::process::id() as i32;
        let all = processes(std::path::Path::new("/proc"));
        let p = all.iter().find(|p| p.pid == me).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(p.exe.as_deref(), exe.to_str());
        assert_eq!(p.uid, Some(crate::euid()));
        assert!(p.ppid.is_some() && !p.args.is_empty() && p.cwd.is_some());
    }
}
