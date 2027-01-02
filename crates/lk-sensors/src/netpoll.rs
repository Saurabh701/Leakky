//! `net` sensor: network attribution without a Network Extension. ARCHITECTURE §4.2.
//!
//! - `lsof -nP -iTCP -sTCP:ESTABLISHED -iUDP -F…` every 2 s → a `net_connection`
//!   event for each (pid, local, remote) not seen in the previous poll.
//! - one long-running `nettop -P -d -L 0 -s 2` (delta mode) → a `net_bytes`
//!   event per process that sent or received data in the interval.
//!
//! - `tcpdump` on connections' opening and closing packets → the same two
//!   events for TCP connections too short for the polls (see `flows.rs`).
//!
//! Known gaps (v2's NEFilterDataProvider closes them): short QUIC and other
//! UDP exchanges are missed, and there is no hostname here, so `remote_host`
//! is empty and baselines key endpoints by /24.

use crate::flows::{Flows, Seen, Shared};
use crate::{is_root, now_ms, Check, CheckStatus, EventTx, Sensor};
use lk_schema::{Event, EventKind, NetProto, ProcessRef, Source};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::task::JoinHandle;

pub const POLL: Duration = Duration::from_secs(2);

pub struct NetPollSensor {
    pub interval: Duration,
}

impl Default for NetPollSensor {
    fn default() -> Self {
        Self { interval: POLL }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Conn {
    pub pid: i32,
    pub proto: &'static str,
    pub local: String,
    pub remote: String,
}

/// Loopback and link-local traffic is local IPC, not egress.
pub(crate) fn is_local(remote: &str) -> bool {
    let host = remote.rsplit_once(':').map_or(remote, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.starts_with("127.")
        || host == "::1"
        || host.starts_with("fe80:")
        || host.starts_with("169.254.")
        || host == "localhost"
}

/// Parse `lsof -F pnPT` output. Records: `p<pid>`, then per fd `P<proto>`,
/// `n<local>-><remote>`, `T<info>` lines.
pub fn parse_lsof(out: &str) -> Vec<Conn> {
    let mut conns = vec![];
    let (mut pid, mut proto) = (0i32, "tcp");
    for line in out.lines() {
        // Field tag = first character. `split_at(1)` would panic on a line
        // starting with a multi-byte character (found by tests/hostile_input.rs).
        let Some(tag_char) = line.chars().next() else {
            continue;
        };
        let (tag, val) = line.split_at(tag_char.len_utf8());
        match tag {
            "p" => pid = val.parse().unwrap_or(0),
            "f" => proto = "tcp",
            "P" => {
                proto = if val.eq_ignore_ascii_case("UDP") {
                    "udp"
                } else {
                    "tcp"
                }
            }
            "n" => {
                if let Some((local, remote)) = val.split_once("->") {
                    if !is_local(remote) && pid > 0 {
                        conns.push(Conn {
                            pid,
                            proto,
                            local: local.into(),
                            remote: remote.into(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    conns
}

/// One nettop delta line: `Google Chrome H.2025,23863106,594353,` → (pid, in, out).
/// `name.pid,bytes_in,bytes_out,` → (pid, in, out). Parsed from the right:
/// the process name is chosen by whoever named the program and may contain
/// commas or dots, which must not shift the numbers onto another pid.
pub fn parse_nettop_line(line: &str) -> Option<(i32, u64, u64)> {
    let line = line.strip_suffix(',').unwrap_or(line);
    let mut f = line.rsplitn(3, ',');
    let bout = f.next()?.trim().parse().ok()?;
    let bin = f.next()?.trim().parse().ok()?;
    let name = f.next()?;
    if name.is_empty() {
        return None; // header
    }
    let pid = name.rsplit_once('.')?.1.parse().ok()?;
    Some((pid, bin, bout))
}

fn event(pid: i32, kind: EventKind) -> Event {
    event_at(now_ms(), pid, kind)
}

fn event_at(ts: i64, pid: i32, kind: EventKind) -> Event {
    Event {
        v: lk_schema::SCHEMA_VERSION,
        ts,
        source: Source::NetPoll,
        process: ProcessRef {
            pid,
            ..Default::default()
        },
        kind,
        attribution: None,
    }
}

fn connection(c: &Conn) -> EventKind {
    let udp = c.proto == "udp";
    EventKind::NetConnection {
        proto: if udp { NetProto::Udp } else { NetProto::Tcp },
        local: Some(c.local.clone()),
        remote: c.remote.clone(),
        remote_host: None,
        state: Some(if udp { "connected" } else { "established" }.into()),
    }
}

/// Why a helper isn't delivering right now (None = it is).
type Problem = Arc<Mutex<Option<String>>>;

/// Run tcpdump until it exits, reporting short connections.
async fn flows_loop(
    tx: &EventTx,
    shared: &Mutex<Shared>,
    problem: &Problem,
    unnamed: &AtomicU64,
) -> anyhow::Result<()> {
    let own = std::process::id() as i32;
    let mut child = crate::flows::command().spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
    let mut lines = BufReader::new(stdout).lines();
    let mut flows = Flows::default();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            line = lines.next_line() => match line? {
                Some(l) => {
                    *problem.lock().unwrap() = None;
                    flows.packet(&l, now_ms());
                }
                None => break,
            },
            _ = tick.tick() => {
                let ready = flows.due(now_ms(), &mut shared.lock().unwrap());
                unnamed.fetch_add(std::mem::take(&mut flows.unnamed), Ordering::Relaxed);
                for s in ready {
                    let ev = match s {
                        Seen::Connection { conn, ts } => event_at(ts, conn.pid, connection(&conn)),
                        Seen::Sent { pid, bytes, ts } => event_at(ts, pid, EventKind::NetBytes {
                            bytes_in: 0,
                            bytes_out: bytes,
                            interval_ms: 0,
                        }),
                    };
                    if ev.process.pid != own && tx.send(ev).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }
    child.wait().await?;
    anyhow::bail!("tcpdump exited")
}

async fn lsof_loop(
    tx: EventTx,
    interval: Duration,
    nettop: Problem,
    short: Problem,
    unnamed: Arc<AtomicU64>,
    shared: Arc<Mutex<Shared>>,
) -> anyhow::Result<()> {
    let own = std::process::id() as i32;
    let mut prev: HashSet<Conn> = HashSet::new();
    let mut tick = tokio::time::interval(interval);
    let mut last_beat = std::time::Instant::now();
    let mut failed_polls = 0u32;
    loop {
        tick.tick().await;
        shared.lock().unwrap().forget(now_ms());
        if last_beat.elapsed() >= crate::HEARTBEAT {
            last_beat = std::time::Instant::now();
            let problem = nettop.lock().unwrap().clone();
            let short = short.lock().unwrap().clone();
            let unnamed = unnamed.swap(0, Ordering::Relaxed);
            let ev = if failed_polls > 0 {
                crate::health_event(
                    Source::NetPoll,
                    "degraded",
                    format!("lsof failed {failed_polls} times in the last {} s: new connections may be missed", crate::HEARTBEAT.as_secs()),
                )
            } else if let Some(p) = problem {
                crate::health_event(
                    Source::NetPoll,
                    "degraded",
                    format!("{p}: upload sizes are not being measured"),
                )
            } else if let Some(p) = short {
                crate::health_event(
                    Source::NetPoll,
                    "degraded",
                    format!("{p}: connections shorter than 2 s may be missed"),
                )
            } else {
                crate::health_event(
                    Source::NetPoll,
                    "ok",
                    format!(
                        "{} open connections, {unnamed} short ones without a program name",
                        prev.len()
                    ),
                )
            };
            failed_polls = 0;
            if tx.send(ev).await.is_err() {
                return Ok(());
            }
        }
        let out = match Command::new(crate::platform::LSOF)
            .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-iUDP", "-FpfnPT"])
            .output()
            .await
        {
            // lsof exits 1 when nothing matches; only an empty, failed run counts.
            Ok(o) if o.status.success() || !o.stdout.is_empty() => o,
            Ok(_) | Err(_) => {
                failed_polls += 1;
                continue;
            }
        };
        let now: HashSet<Conn> = parse_lsof(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .filter(|c| c.pid != own)
            .collect();
        // The first poll reports what's already open, so baselines learn it.
        for c in now.difference(&prev) {
            if !shared.lock().unwrap().first(c, now_ms()) {
                continue; // already reported from its opening packet
            }
            if tx.send(event(c.pid, connection(c))).await.is_err() {
                return Ok(());
            }
        }
        prev = now;
    }
}

fn nettop_command(interval: Duration) -> Command {
    let secs = interval.as_secs().max(1).to_string();
    // Through script(1), which gives it a terminal. Into a pipe, nettop saves
    // up 16 KB before writing anything: sizes came up to half a minute late,
    // after the window that ties an upload to the secret read before it.
    let mut c = Command::new("/usr/bin/script");
    c.args([
        "-q",
        "/dev/null",
        "/usr/bin/nettop",
        "-P",
        "-d",
        "-L",
        "0",
        "-s",
        &secs,
        "-J",
        "bytes_in,bytes_out",
        "-x",
    ])
    // Keep its input open (the Child holds the other end). A launchd daemon's
    // own stdin is /dev/null, and nettop re-reads an input that has ended in
    // a busy loop: a whole CPU core, all the time.
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null())
    .kill_on_drop(true);
    c
}

async fn nettop_loop(
    tx: EventTx,
    interval: Duration,
    problem: Problem,
    shared: &Mutex<Shared>,
) -> anyhow::Result<()> {
    let mut child = nettop_command(interval).spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
    let mut lines = BufReader::new(stdout).lines();
    let own = std::process::id() as i32;
    // nettop's first block is cumulative totals since each process started;
    // later blocks are deltas. Skip the first so old traffic isn't "new".
    let mut headers = 0;
    let interval_ms = interval.as_millis() as u64;
    let (held, mut waiting) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Event)>(10_000);
    let forward = async move {
        while let Some((due, ev)) = waiting.recv().await {
            tokio::time::sleep_until(due).await;
            if tx.send(ev).await.is_err() {
                return;
            }
        }
    };
    let read = async move {
        while let Some(line) = lines.next_line().await? {
            let line = line.trim_end(); // a terminal ends lines with \r\n
            if line.starts_with(',') {
                headers += 1;
                continue;
            }
            if headers < 2 {
                continue;
            }
            if problem.lock().unwrap().is_some() {
                *problem.lock().unwrap() = None;
            }
            let Some((pid, bytes_in, bytes_out)) = parse_nettop_line(line) else {
                continue;
            };
            if pid == own || (bytes_in == 0 && bytes_out == 0) {
                continue;
            }
            if bytes_out > 0 {
                shared.lock().unwrap().nettop(pid, now_ms());
            }
            let kind = EventKind::NetBytes {
                bytes_in,
                bytes_out,
                interval_ms,
            };
            let due = tokio::time::Instant::now() + crate::flows::HOLD_SIZES;
            if held.send((due, event(pid, kind))).await.is_err() {
                break;
            }
        }
        anyhow::Ok(())
    };
    let (res, ()) = tokio::join!(read, forward);
    res?;
    child.wait().await?;
    anyhow::bail!("nettop exited")
}

impl Sensor for NetPollSensor {
    fn name(&self) -> &'static str {
        "net"
    }

    fn check(&self) -> Vec<Check> {
        vec![
            Check::cond(
                "lsof present",
                std::path::Path::new(crate::platform::LSOF).exists(),
                CheckStatus::Fail,
                "lsof missing",
            ),
            Check::cond(
                "nettop present",
                std::path::Path::new("/usr/bin/nettop").exists(),
                CheckStatus::Fail,
                "nettop missing",
            ),
            Check::cond(
                "net sees all processes",
                is_root(),
                CheckStatus::Warn,
                "lsof only lists other users' sockets as root",
            ),
        ]
    }

    fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
        let interval = self.interval;
        tokio::spawn(async move {
            let bytes_tx = tx.clone();
            let shared: Arc<Mutex<Shared>> = Arc::default();
            let problem: Problem = Arc::default();
            let short: Problem = Arc::default();
            let unnamed: Arc<AtomicU64> = Arc::default();
            let (tx2, shared2, short2, unnamed2) =
                (tx.clone(), shared.clone(), short.clone(), unnamed.clone());
            let flows = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    let started = std::time::Instant::now();
                    if let Err(e) = flows_loop(&tx2, &shared2, &short2, &unnamed2).await {
                        tracing::warn!(error = %e, "watching short connections stopped; restarting in {backoff:?}");
                        *short2.lock().unwrap() = Some(format!("tcpdump stopped ({e})"));
                    }
                    if tx2.is_closed() {
                        return;
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = if started.elapsed() > Duration::from_secs(300) {
                        Duration::from_secs(1)
                    } else {
                        (backoff * 2).min(Duration::from_secs(60))
                    };
                }
            });
            let shared3 = shared.clone();
            let p2 = problem.clone();
            let nettop = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    if let Err(e) =
                        nettop_loop(bytes_tx.clone(), interval, p2.clone(), &shared3).await
                    {
                        if bytes_tx.is_closed() {
                            return;
                        }
                        tracing::warn!(error = %e, "nettop stopped; restarting in {backoff:?}");
                        *p2.lock().unwrap() = Some(format!("nettop stopped ({e})"));
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            });
            let res = lsof_loop(tx, interval, problem, short, unnamed, shared).await;
            nettop.abort();
            flows.abort();
            res
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// nettop once used a whole core when run as a background service.
    #[cfg(target_os = "macos")] // runs the real nettop
    #[tokio::test]
    async fn nettop_does_not_spin() {
        let child = nettop_command(Duration::from_secs(2)).spawn().unwrap();
        tokio::time::sleep(Duration::from_secs(4)).await;
        let script = child.id().expect("still running").to_string();
        let out = std::process::Command::new("/usr/bin/pgrep")
            .args(["-P", &script])
            .output()
            .unwrap();
        let pid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let out = std::process::Command::new("/bin/ps")
            .args(["-o", "time=", "-p", &pid])
            .output()
            .unwrap();
        // "0:00.08": minutes, then seconds
        let time = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let (min, sec) = time.rsplit_once(':').expect("still running");
        let used = min.parse::<f64>().unwrap() * 60.0 + sec.parse::<f64>().unwrap();
        assert!(used < 2.0, "nettop used {used} s of CPU in 4 s");
    }

    /// Into a plain pipe, nettop's reports came up to half a minute late.
    #[cfg(target_os = "macos")] // runs the real nettop
    #[tokio::test]
    async fn nettop_reports_on_time_and_stops_with_us() {
        let mut child = nettop_command(Duration::from_secs(1)).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut blocks = 0;
        let three = async {
            while blocks < 3 {
                let l = lines.next_line().await.unwrap().expect("still running");
                blocks += usize::from(l.starts_with(','));
            }
        };
        tokio::time::timeout(Duration::from_secs(10), three)
            .await
            .expect("three reports within 10 s");
        let script = child.id().unwrap().to_string();
        let children = || {
            let out = std::process::Command::new("/usr/bin/pgrep")
                .args(["-P", &script])
                .output();
            String::from_utf8_lossy(&out.unwrap().stdout)
                .trim()
                .to_owned()
        };
        let nettop = children();
        assert!(!nettop.is_empty());
        drop(lines);
        drop(child); // killed, as when Leakky stops
        for _ in 0..50 {
            let alive = std::process::Command::new("/bin/ps")
                .args(["-p", &nettop])
                .output();
            if !alive.unwrap().status.success() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nettop {nettop} is still running");
    }

    #[test]
    fn parses_lsof_records() {
        let out =
            "p100\ncnode\nf10\nPTCP\nn192.168.1.20:52144->203.0.113.50:443\nTST=ESTABLISHED\n\
                   f11\nPTCP\nn127.0.0.1:5000->127.0.0.1:61000\nTST=ESTABLISHED\n\
                   p200\nf5\nPUDP\nn*:5353\nf6\nPUDP\nn[2001:db8::1]:5000->[2606:4700::1]:443\n";
        let c = parse_lsof(out);
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].pid, c[0].remote.as_str()), (100, "203.0.113.50:443"));
        assert_eq!((c[1].pid, c[1].proto), (200, "udp"));
    }

    #[test]
    fn parses_nettop() {
        assert_eq!(
            parse_nettop_line("Google Chrome H.2025,23863106,594353,"),
            Some((2025, 23863106, 594353))
        );
        assert_eq!(
            parse_nettop_line("2.1.332.18715,12219,31761,"),
            Some((18715, 12219, 31761))
        );
        assert_eq!(parse_nettop_line(",bytes_in,bytes_out,"), None);
        // a program named to shift the fields onto pid 1
        assert_eq!(
            parse_nettop_line("evil,1.1,0,0.4242,999999,5,"),
            Some((4242, 999999, 5))
        );
        assert_eq!(parse_nettop_line("a.b.c 2.77,1,2,"), Some((77, 1, 2)));
    }

    #[test]
    fn local_addresses() {
        assert!(is_local("127.0.0.1:80"));
        assert!(is_local("[::1]:80"));
        assert!(is_local("[fe80:15::699e:8ec2:d93f:fe7a]:1024"));
        assert!(!is_local("203.0.113.5:443"));
    }
}
