//! `net` sensor: network attribution without a Network Extension. ARCHITECTURE §4.2.
//!
//! - `lsof -nP -iTCP -sTCP:ESTABLISHED -iUDP -F…` every 2 s → a `net_connection`
//!   event for each (pid, local, remote) not seen in the previous poll.
//! - one long-running `nettop -P -d -L 0 -s 2` (delta mode) → a `net_bytes`
//!   event per process that sent or received data in the interval.
//!
//! Known gaps (v2's NEFilterDataProvider closes them): connections shorter
//! than the poll interval are missed, and there is no hostname/SNI, so
//! `remote_host` is empty and baselines key endpoints by /24.

use crate::{is_root, now_ms, Check, CheckStatus, EventTx, Sensor};
use lk_schema::{Event, EventKind, NetProto, ProcessRef, Source};
use std::collections::HashSet;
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
fn is_local(remote: &str) -> bool {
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
    Event {
        v: lk_schema::SCHEMA_VERSION,
        ts: now_ms(),
        source: Source::NetPoll,
        process: ProcessRef {
            pid,
            ..Default::default()
        },
        kind,
        attribution: None,
    }
}

/// Why nettop isn't delivering byte counts right now (None = it is).
type NettopProblem = Arc<Mutex<Option<String>>>;

async fn lsof_loop(tx: EventTx, interval: Duration, nettop: NettopProblem) -> anyhow::Result<()> {
    let own = std::process::id() as i32;
    let mut prev: HashSet<Conn> = HashSet::new();
    let mut tick = tokio::time::interval(interval);
    let mut last_beat = std::time::Instant::now();
    let mut failed_polls = 0u32;
    loop {
        tick.tick().await;
        if last_beat.elapsed() >= crate::HEARTBEAT {
            last_beat = std::time::Instant::now();
            let problem = nettop.lock().unwrap().clone();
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
            } else {
                crate::health_event(
                    Source::NetPoll,
                    "ok",
                    format!("{} open connections", prev.len()),
                )
            };
            failed_polls = 0;
            if tx.send(ev).await.is_err() {
                return Ok(());
            }
        }
        let out = match Command::new("/usr/sbin/lsof")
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
            let kind = EventKind::NetConnection {
                proto: if c.proto == "udp" {
                    NetProto::Udp
                } else {
                    NetProto::Tcp
                },
                local: Some(c.local.clone()),
                remote: c.remote.clone(),
                remote_host: None,
                state: Some(
                    if c.proto == "udp" {
                        "connected"
                    } else {
                        "established"
                    }
                    .into(),
                ),
            };
            if tx.send(event(c.pid, kind)).await.is_err() {
                return Ok(());
            }
        }
        prev = now;
    }
}

fn nettop_command(interval: Duration) -> Command {
    let secs = interval.as_secs().max(1).to_string();
    let mut c = Command::new("/usr/bin/nettop");
    c.args([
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
    problem: NettopProblem,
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
    while let Some(line) = lines.next_line().await? {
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
        let Some((pid, bytes_in, bytes_out)) = parse_nettop_line(&line) else {
            continue;
        };
        if pid == own || (bytes_in == 0 && bytes_out == 0) {
            continue;
        }
        let kind = EventKind::NetBytes {
            bytes_in,
            bytes_out,
            interval_ms,
        };
        if tx.send(event(pid, kind)).await.is_err() {
            break;
        }
    }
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
                std::path::Path::new("/usr/sbin/lsof").exists(),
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
            let problem: NettopProblem = Arc::new(Mutex::new(None));
            let p2 = problem.clone();
            let nettop = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    if let Err(e) = nettop_loop(bytes_tx.clone(), interval, p2.clone()).await {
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
            let res = lsof_loop(tx, interval, problem).await;
            nettop.abort();
            res
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// nettop once used a whole core when run as a background service.
    #[tokio::test]
    async fn nettop_does_not_spin() {
        let child = nettop_command(Duration::from_secs(2)).spawn().unwrap();
        tokio::time::sleep(Duration::from_secs(4)).await;
        let pid = child.id().expect("still running").to_string();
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
