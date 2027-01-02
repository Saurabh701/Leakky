//! `kernel` and `net` sensors (Linux): programs starting and ending, files
//! being opened, created, renamed and deleted, programs reading each other's
//! memory, and network connections and sizes, seen by a small eBPF program
//! (bpf/leakky.bpf.c). Needs root and kernel 5.17+ with BTF.
//!
//! The kernel side sends small records. This file joins them into events: a
//! program start comes as four records, and a delete or rename counts only
//! once the kernel has said that it worked.
//!
//! Only the loading at the end needs Linux, so the rest is tested everywhere.

use lk_schema::{Event, EventKind, FileAccess, NetProto, ProcessRef, Source, TsMs};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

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
const MEMORY: u32 = 14;
const ENVIRON: u32 = 15;
const CONNECT: u32 = 16;
const TRAFFIC: u32 = 17;

const TRUNCATED: u32 = 1;
const HEADER: usize = 40;
/// More half-finished records than this means their endings were lost.
const MAX_WAITING: usize = 4096;
/// A program whose sizes weren't seen for this many looks, one a second, has
/// ended. Long enough for its last record to have been read.
const GONE: u32 = 60;
/// A program looking into others is reported again after this long (1 min).
const LOOK_AGAIN: u64 = 60_000_000_000;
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

/// `struct conn`: this end and the other one.
fn ends(b: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ip = |at: usize| -> Option<IpAddr> {
        let a: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
        Some(Ipv6Addr::from(a).to_canonical())
    };
    let port = |at: usize| Some([*b.get(at)?, *b.get(at + 1)?]);
    Some((
        SocketAddr::new(ip(0)?, u16::from_ne_bytes(port(32)?)),
        SocketAddr::new(ip(16)?, u16::from_be_bytes(port(34)?)),
    ))
}

#[cfg(any(target_os = "linux", test))]
/// The DNS servers named in a resolv.conf.
fn nameservers(conf: &str) -> Vec<IpAddr> {
    conf.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse().ok())
        .collect()
}

/// `struct traffic`: what a program has sent and received so far.
#[derive(Debug, Clone, Copy)]
pub struct Traffic {
    pub ts: u64,
    pub out: u64,
    pub inn: u64,
    pub ppid: u32,
    pub start: u32,
    pub uid: u32,
}

impl Traffic {
    pub const SIZE: usize = 40;

    pub fn parse(b: &[u8]) -> Option<Self> {
        let b: &[u8; Self::SIZE] = b.get(..Self::SIZE)?.try_into().ok()?;
        let long = |at: usize| u64::from_ne_bytes(std::array::from_fn(|i| b[at + i]));
        let int = |at: usize| u32::from_ne_bytes(std::array::from_fn(|i| b[at + i]));
        Some(Self {
            ts: long(0),
            out: long(8),
            inn: long(16),
            ppid: int(24),
            start: int(28),
            uid: int(32),
        })
    }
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
    /// By pid: when it started, and what it had sent and received when that
    /// was last reported. Last, the look it was seen in.
    traffic: HashMap<i32, (u32, u64, u64, u32)>,
    looks: u32,
    /// When a program last looked into another one, by pid and kind.
    looked: HashMap<(i32, u32), u64>,
    /// This computer's DNS servers. Every program that goes online asks them
    /// first: that isn't where it's going.
    resolvers: Vec<IpAddr>,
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
            traffic: HashMap::new(),
            looks: 0,
            looked: HashMap::new(),
            resolvers: vec![],
            records: 0,
            unreadable: 0,
        }
    }

    pub fn set_boot(&mut self, boot_ms: TsMs) {
        self.boot_ms = boot_ms;
    }

    pub fn set_resolvers(&mut self, all: Vec<IpAddr>) {
        self.resolvers = all;
    }

    /// After each look at all programs' sizes: forget those whose ending was
    /// lost. Never the others, or all they ever sent would count as new.
    pub fn looked_at_traffic(&mut self) {
        self.looks = self.looks.wrapping_add(1);
        let now = self.looks;
        self.traffic.retain(|_, t| now.wrapping_sub(t.3) <= GONE);
    }

    /// What `pid` sent and received since this was last asked.
    pub fn traffic(&mut self, pid: i32, t: &Traffic) -> Option<Event> {
        let before = self
            .traffic
            .insert(pid, (t.start, t.out, t.inn, self.looks))
            .filter(|b| b.0 == t.start);
        let (_, out, inn, _) = before.unwrap_or_default();
        let (bytes_out, bytes_in) = (t.out.saturating_sub(out), t.inn.saturating_sub(inn));
        if bytes_out == 0 && bytes_in == 0 {
            return None;
        }
        let h = Header {
            ts: t.ts,
            kind: TRAFFIC,
            tid: 0,
            pid,
            ppid: t.ppid as i32,
            start: t.start,
            uid: t.uid,
            aux: 0,
            flags: 0,
        };
        let ev = self.event(
            &h,
            EventKind::NetBytes {
                bytes_in,
                bytes_out,
                interval_ms: 0,
            },
        );
        self.unless_ours(&h, ev).pop()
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
                self.traffic.remove(&h.pid);
                self.looked.remove(&(h.pid, MEMORY));
                self.looked.remove(&(h.pid, ENVIRON));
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
            MEMORY | ENVIRON => {
                // One that goes through all programs is one event, not
                // hundreds.
                if self.looked.len() > MAX_WAITING {
                    // The newer half stays: those are still held back.
                    let mut times: Vec<u64> = self.looked.values().copied().collect();
                    let (_, middle, _) = times.select_nth_unstable(MAX_WAITING / 2);
                    let middle = *middle;
                    self.looked.retain(|_, t| *t > middle);
                }
                let last = self.looked.get(&(h.pid, h.kind));
                if last.is_some_and(|t| h.ts.saturating_sub(*t) < LOOK_AGAIN) {
                    return vec![];
                }
                self.looked.insert((h.pid, h.kind), h.ts);
                let access = if h.kind == MEMORY {
                    "memory"
                } else {
                    "environment"
                };
                EventKind::ProcessAccess {
                    target_pid: h.aux,
                    access: access.into(),
                }
            }
            CONNECT => {
                let Some((local, remote)) = ends(data) else {
                    self.unreadable += 1;
                    return vec![];
                };
                if remote.port() == 53 && self.resolvers.contains(&remote.ip()) {
                    return vec![];
                }
                let udp = h.aux == 17;
                EventKind::NetConnection {
                    proto: if udp { NetProto::Udp } else { NetProto::Tcp },
                    local: Some(local.to_string()),
                    remote: remote.to_string(),
                    remote_host: None,
                    state: Some(if udp { "connected" } else { "established" }.into()),
                }
            }
            TRAFFIC => {
                let Some(t) = Traffic::parse(data) else {
                    self.unreadable += 1;
                    return vec![];
                };
                return self.traffic(h.pid, &t).into_iter().collect();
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
            source: match kind {
                EventKind::NetConnection { .. } | EventKind::NetBytes { .. } => Source::NetPoll,
                _ => Source::Kernel,
            },
            process: self.process(h),
            kind,
            attribution: None,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
/// What to report every so often: `lost` records didn't fit in the buffer,
/// not counting those about the network.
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
/// The same for the network. `lost`: only records about it.
fn net_beat(connections: u64, lost: u64, secs: u64) -> Event {
    let (status, detail) = if lost > 0 {
        (
            "degraded",
            format!("{lost} network records were lost in the last {secs} s: some connections or uploads may be missing"),
        )
    } else {
        (
            "ok",
            format!("{connections} new connections in the last {secs} s"),
        )
    };
    crate::health_event(Source::NetPoll, status, detail)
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
    use aya::maps::{Array, HashMap as BpfMap, MapData, PerCpuArray, RingBuf};
    use aya::programs::{BtfTracePoint, FEntry, FExit};
    use aya::{Btf, Ebpf};
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};
    use tokio::io::unix::AsyncFd;
    use tokio::task::JoinHandle;

    static PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/leakky.bpf.o"));
    const BTF: &str = "/sys/kernel/btf/vmlinux";

    /// Connections wait this long before they're reported, so that the
    /// website's name, which a program sends first, is known by then. Sizes
    /// wait longer: they only count for a connection that's known.
    const HOLD: Duration = Duration::from_millis(1000);
    const HOLD_SIZES: Duration = Duration::from_millis(1700);
    /// More than this is let go early.
    const MAX_HELD: usize = 20_000;

    pub struct KernelSensor;

    /// Network events that wait for their time.
    #[derive(Default)]
    struct Held {
        by_due: BTreeMap<(Instant, u64), Event>,
        n: u64,
    }

    impl Held {
        /// The event back if it needn't wait.
        fn put(&mut self, ev: Event) -> Option<Event> {
            let hold = match ev.kind {
                EventKind::NetConnection { .. } => HOLD,
                EventKind::NetBytes { .. } => HOLD_SIZES,
                _ => return Some(ev),
            };
            self.n += 1;
            self.by_due.insert((Instant::now() + hold, self.n), ev);
            None
        }

        fn take(&mut self) -> Option<Event> {
            let first = self.by_due.first_entry()?;
            let ready = first.key().0 <= Instant::now();
            (ready || self.by_due.len() > MAX_HELD)
                .then(|| self.by_due.pop_first())
                .flatten()
                .map(|(_, ev)| ev)
        }
    }

    fn resolvers() -> Vec<IpAddr> {
        ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
            .iter()
            .filter_map(|f| std::fs::read_to_string(f).ok())
            .flat_map(|s| nameservers(&s))
            .collect()
    }

    struct Loaded {
        /// Watching stops when this is dropped.
        _ebpf: Ebpf,
        events: AsyncFd<RingBuf<MapData>>,
        lost: PerCpuArray<MapData, u64>,
        traffic: BpfMap<MapData, u32, [u8; Traffic::SIZE]>,
        /// Why the network can't be watched.
        no_net: Option<String>,
    }

    fn fentry(ebpf: &mut Ebpf, btf: &Btf, program: &str, hook: &str) -> anyhow::Result<()> {
        let p: &mut FEntry = ebpf
            .program_mut(program)
            .with_context(|| program.to_owned())?
            .try_into()?;
        p.load(hook, btf).with_context(|| hook.to_owned())?;
        p.attach().with_context(|| hook.to_owned())?;
        Ok(())
    }

    fn fexit(ebpf: &mut Ebpf, btf: &Btf, program: &str, hook: &str) -> anyhow::Result<()> {
        let p: &mut FExit = ebpf
            .program_mut(program)
            .with_context(|| program.to_owned())?
            .try_into()?;
        p.load(hook, btf).with_context(|| hook.to_owned())?;
        p.attach().with_context(|| hook.to_owned())?;
        Ok(())
    }

    fn tracepoint(ebpf: &mut Ebpf, btf: &Btf, program: &str, hook: &str) -> anyhow::Result<()> {
        let p: &mut BtfTracePoint = ebpf
            .program_mut(program)
            .with_context(|| program.to_owned())?
            .try_into()?;
        p.load(hook, btf).with_context(|| hook.to_owned())?;
        p.attach().with_context(|| hook.to_owned())?;
        Ok(())
    }

    fn watch_network(ebpf: &mut Ebpf, btf: &Btf) -> anyhow::Result<()> {
        tracepoint(ebpf, btf, "on_state", "inet_sock_set_state")?;
        fexit(ebpf, btf, "on_tcp_send", "tcp_sendmsg_locked")?;
        fexit(ebpf, btf, "on_udp_send", "udp_sendmsg")?;
        fentry(ebpf, btf, "on_tcp_receive", "tcp_cleanup_rbuf")?;
        fentry(ebpf, btf, "on_udp_receive", "skb_consume_udp")?;
        // Not every kernel has these.
        for (program, hook) in [
            ("on_udp6_send", "udpv6_sendmsg"),
            ("on_tcp_sendpage", "tcp_sendpage"),
            ("on_mptcp_send", "mptcp_sendmsg"),
        ] {
            if let Err(e) = fexit(ebpf, btf, program, hook) {
                tracing::debug!("not watched: {}", short(&format!("{e:#}")));
            }
        }
        Ok(())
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
            tracepoint(&mut ebpf, &btf, program, hook)?;
        }
        // The results first: a change must never wait for one that can't come.
        for (program, hook) in [
            ("unlinked", "vfs_unlink"),
            ("renamed", "vfs_rename"),
            ("linked", "vfs_link"),
            ("symlinked", "vfs_symlink"),
            ("on_memory", "security_ptrace_access_check"),
            ("on_environ", "environ_open"),
        ] {
            fexit(&mut ebpf, &btf, program, hook)?;
        }
        for (program, hook) in [
            ("on_unlink", "security_path_unlink"),
            ("on_rename", "security_path_rename"),
            ("on_link", "security_path_link"),
            ("on_symlink", "security_path_symlink"),
            ("on_open", "security_file_open"),
        ] {
            fentry(&mut ebpf, &btf, program, hook)?;
        }
        // Files and programs are still worth watching without it.
        let no_net = watch_network(&mut ebpf, &btf)
            .err()
            .map(|e| short(&format!("{e:#}")));
        let traffic = BpfMap::try_from(ebpf.take_map("TRAFFIC_BY").context("no TRAFFIC_BY map")?)?;
        let events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
        let lost = PerCpuArray::try_from(ebpf.take_map("LOST").context("no LOST map")?)?;
        // SAFETY: the ring buffer keeps its file open, and returns the same
        // one, for as long as it exists; `AsyncFd` owns it from here on.
        #[allow(unsafe_code)]
        let events = unsafe { AsyncFd::register(events)? };
        Ok(Loaded {
            events,
            lost,
            traffic,
            no_net,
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
                joiner.set_resolvers(resolvers());
                let mut held = Held::default();
                let mut connections = 0u64;
                let mut sizes = tokio::time::interval(Duration::from_secs(1));
                // After a pause, don't look many times at once: see GONE.
                sizes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut release = tokio::time::interval(Duration::from_millis(100));
                let mut lost_before = [0; 2];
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
                                    if matches!(ev.kind, EventKind::NetConnection { .. }) {
                                        connections += 1;
                                    }
                                    if let Some(ev) = held.put(ev) {
                                        if tx.send(ev).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            if empty {
                                guard.clear_ready();
                            }
                        }
                        _ = sizes.tick(), if l.no_net.is_none() => {
                            // One that ends meanwhile reports its own.
                            for (pid, t) in l.traffic.iter().flatten() {
                                if let Some(t) = Traffic::parse(&t) {
                                    joiner.traffic(pid as i32, &t).and_then(|ev| held.put(ev));
                                }
                            }
                            joiner.looked_at_traffic();
                        }
                        _ = release.tick() => {
                            while let Some(ev) = held.take() {
                                if tx.send(ev).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        _ = tick.tick() => {
                            if !first && since.elapsed() < HEARTBEAT {
                                continue;
                            }
                            first = false;
                            // In the order of the kernel side's OTHER, NETWORK.
                            let mut lost = [0u64; 2];
                            for (i, n) in lost.iter_mut().enumerate() {
                                *n = l.lost.get(&(i as u32), 0)?.iter().sum();
                            }
                            let new = [lost[0] - lost_before[0], lost[1] - lost_before[1]];
                            lost_before = lost;
                            let secs = since.elapsed().as_secs();
                            let net = match &l.no_net {
                                Some(why) => crate::health_event(Source::NetPoll, "down", why.clone()),
                                None => net_beat(connections, new[1], secs),
                            };
                            connections = 0;
                            joiner.set_resolvers(resolvers());
                            if tx.send(net).await.is_err() {
                                return Ok(());
                            }
                            let ev = beat(joiner.records, joiner.unreadable, new[0], secs);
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

    fn conn(remote: &str, port: u16) -> Vec<u8> {
        let ip = |s: &str| match s.parse().unwrap() {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        };
        let mut b = [ip("10.0.0.5"), ip(remote)].concat();
        b.extend(51000u16.to_ne_bytes());
        b.extend(port.to_be_bytes());
        b
    }

    #[test]
    fn connections() {
        let mut j = joiner();
        let ev = j
            .add(&rec(CONNECT, 70, 6, 0, &conn("203.0.113.9", 443)))
            .remove(0);
        assert_eq!(ev.source, Source::NetPoll);
        assert_eq!(ev.process.exe.as_deref(), Some("/usr/bin/bash"));
        assert!(
            matches!(ev.kind, EventKind::NetConnection { proto: NetProto::Tcp, local: Some(l), remote, .. }
                if l == "10.0.0.5:51000" && remote == "203.0.113.9:443")
        );
        let ev = j
            .add(&rec(CONNECT, 70, 17, 0, &conn("2001:db8::1", 443)))
            .remove(0);
        assert!(
            matches!(ev.kind, EventKind::NetConnection { proto: NetProto::Udp, remote, .. }
                if remote == "[2001:db8::1]:443")
        );
        // Asking this computer's DNS server isn't a destination; another's is.
        j.set_resolvers(nameservers("# x\nnameserver 10.0.0.1\noptions edns0\n"));
        let dns = |j: &mut Joiner, ip| j.add(&rec(CONNECT, 70, 17, 0, &conn(ip, 53))).len();
        assert_eq!((dns(&mut j, "10.0.0.1"), dns(&mut j, "10.0.0.2")), (0, 1));
        assert!(j.add(&rec(CONNECT, 70, 6, 0, &[0; 35])).is_empty(), "short");
        assert_eq!(j.unreadable, 1);
    }

    #[test]
    fn sizes_are_what_was_added() {
        let mut j = joiner();
        let t = |start, out, inn| Traffic {
            ts: 0,
            out,
            inn,
            ppid: 9,
            start,
            uid: 1000,
        };
        let mut add = |t: Traffic| match j.traffic(70, &t)?.kind {
            EventKind::NetBytes {
                bytes_in,
                bytes_out,
                ..
            } => Some((bytes_out, bytes_in)),
            _ => None,
        };
        assert_eq!(add(t(1, 100, 5)), Some((100, 5)));
        assert_eq!(add(t(1, 100, 5)), None);
        assert_eq!(add(t(1, 150, 5)), Some((50, 0)));
        assert_eq!(add(t(2, 40, 0)), Some((40, 0)), "another program");
        // as a record, when the program ends
        let mut b = vec![];
        for x in [0u64, 90, 0] {
            b.extend(x.to_ne_bytes());
        }
        for x in [9u32, 2, 1000, 0] {
            b.extend(x.to_ne_bytes());
        }
        let ev = j.add(&rec(TRAFFIC, 70, 0, 0, &b)).remove(0);
        assert!(matches!(ev.kind, EventKind::NetBytes { bytes_out: 50, .. }));
        assert!(j.add(&rec(TRAFFIC, 70, 0, 0, &b[1..])).is_empty());
    }

    #[test]
    fn old_traffic_is_never_new_again() {
        let mut j = joiner();
        let t = |out| Traffic {
            ts: 0,
            out,
            inn: 0,
            ppid: 9,
            start: 1,
            uid: 1000,
        };
        let sent = |ev: Option<Event>| match ev?.kind {
            EventKind::NetBytes { bytes_out, .. } => Some(bytes_out),
            _ => None,
        };
        // Many programs whose endings were lost, and two that go on.
        for pid in 1000..1000 + 10 * MAX_WAITING as i32 {
            j.traffic(pid, &t(5));
        }
        assert_eq!(sent(j.traffic(70, &t(1_000_000))), Some(1_000_000));
        assert_eq!(sent(j.traffic(71, &t(1_000_000))), Some(1_000_000));
        for _ in 0..GONE {
            assert_eq!(sent(j.traffic(70, &t(1_000_000))), None);
            j.looked_at_traffic();
        }
        // its last record may be read a while after it ended
        assert_eq!(sent(j.traffic(71, &t(1_000_007))), Some(7));
        j.looked_at_traffic();
        assert_eq!(j.traffic.len(), 2, "the others are forgotten");
        assert_eq!(sent(j.traffic(70, &t(1_000_010))), Some(10));
    }

    #[test]
    fn looking_into_other_programs() {
        let mut j = joiner();
        for (kind, name) in [(MEMORY, "memory"), (ENVIRON, "environment")] {
            let ev = j.add(&rec(kind, 70, 42, 0, b"")).remove(0);
            assert!(
                matches!(ev.kind, EventKind::ProcessAccess { target_pid: 42, access } if access == name)
            );
            assert!(j.add(&rec(kind, 70, 43, 0, b"")).is_empty(), "the next one");
            let mut later = rec(kind, 70, 44, 0, b"");
            later[..8].copy_from_slice(&(2 * LOOK_AGAIN).to_ne_bytes());
            assert_eq!(j.add(&later).len(), 1);
        }
        j.add(&rec(EXIT, 70, 0, 0, b""));
        assert_eq!(j.add(&rec(MEMORY, 70, 42, 0, b"")).len(), 1, "a new one");
        // Many at once: the oldest are forgotten, not the latest.
        let mut j = joiner();
        let look = |j: &mut Joiner, pid: i32| {
            let mut r = rec(MEMORY, pid, 42, 0, b"");
            r[..8].copy_from_slice(&(pid as u64).to_ne_bytes());
            j.add(&r).len()
        };
        for pid in 100..100 + 3 * MAX_WAITING as i32 {
            assert_eq!(look(&mut j, pid), 1);
            assert_eq!(look(&mut j, pid - 99.min(pid - 100)), 0, "{pid}");
        }
        assert!(j.looked.len() <= MAX_WAITING + 1);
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
        for (lost, want) in [(0, "ok"), (2, "degraded")] {
            let ev = net_beat(4, lost, 30);
            assert_eq!(ev.source, Source::NetPoll);
            assert!(matches!(ev.kind, EventKind::SensorHealth { status, .. } if status == want));
        }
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
