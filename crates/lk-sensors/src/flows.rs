//! Short TCP connections, for the `net` sensor.
//!
//! `lsof` looks every 2 seconds, so a quick upload can open and close unseen.
//! Apple's `tcpdump` reports every connection's opening and closing packets
//! with the process behind them. Only those packets are read (no contents).
//!
//! `--immediate-mode` matters: macOS looks the process up when tcpdump reads
//! the packet. Batched, most programs that live for milliseconds are gone by
//! then; read at once, all 130 in a test were named, and named correctly.
//!
//! TCP only: QUIC (HTTP/3) has no such packets, so there `lsof` is all we have.

use crate::netpoll::{is_local, Conn};
use std::collections::HashMap;
use std::net::IpAddr;
use tokio::process::Command;

/// Opening and closing packets: IPv4, then IPv6 (`tcp[]` doesn't cover it).
const FILTER: &str =
    "(tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) != 0) or (ip6[6] = 6 and ip6[53] & 7 != 0)";
/// Wait before reporting, so the file reads and program start that led to a
/// connection, and the website's name, arrive first.
const HOLD_MS: i64 = 1_000;
/// nettop's sizes wait longer than that, so a connection is always reported
/// before the bytes it sent.
pub const HOLD_SIZES: std::time::Duration = std::time::Duration::from_millis(1_700);
/// Wait after the close for nettop (every 2 s) to report the same bytes. It
/// normally does, even for programs that have exited; this is the backup.
const NETTOP_MS: i64 = 2_500;
/// Give up on an unanswered attempt; after this, nettop measures the bytes.
const FORGET_MS: i64 = 60_000;
/// Bound under a flood of connections.
const MAX: usize = 10_000;

pub fn command() -> Command {
    let mut c = Command::new(crate::names::TCPDUMP);
    // -S: absolute sequence numbers; their difference is what was sent.
    c.args(["--immediate-mode", "-n", "-l", "-S", "-k", "INPD"])
        .args(["-i", "pktap,all", "-s", "128", FILTER])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    c
}

/// What the two pollers and this module tell each other, so nothing is
/// reported or counted twice.
#[derive(Default)]
pub struct Shared {
    /// Connections already reported, and when.
    reported: HashMap<Conn, i64>,
    /// Last time nettop reported bytes sent by a process.
    sent: HashMap<i32, i64>,
}

impl Shared {
    /// True the first time a connection is reported.
    pub fn first(&mut self, c: &Conn, now: i64) -> bool {
        self.reported.insert(c.clone(), now).is_none()
    }

    pub fn nettop(&mut self, pid: i32, now: i64) {
        self.sent.insert(pid, now);
    }

    fn sent_since(&self, pid: i32, t: i64) -> bool {
        self.sent.get(&pid).is_some_and(|s| *s >= t)
    }

    /// Called by the lsof check, which runs even when tcpdump can't.
    pub fn forget(&mut self, now: i64) {
        self.reported.retain(|_, t| now - *t < FORGET_MS);
        self.sent.retain(|_, t| now - *t < FORGET_MS);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Packet {
    out: bool,
    pid: Option<i32>,
    from: String,
    to: String,
    syn: bool,
    ack: bool,
    end: bool,
    /// Sequence number just after this packet's data.
    seq: Option<u32>,
}

/// `1.2.3.4.443` → `1.2.3.4:443`, IPv6 in brackets: how lsof writes them.
fn endpoint(s: &str) -> Option<String> {
    let (ip, port) = s.rsplit_once('.')?;
    let port: u16 = port.parse().ok()?;
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => Some(format!("{a}:{port}")),
        IpAddr::V6(a) => Some(format!("[{a}]:{port}")),
    }
}

/// `… (en0, proc curl:123, out) IP 10.0.0.5.51000 > 1.2.3.4.443: Flags [S], seq 9, …`
///
/// Whoever wrote the program chose its name, which may imitate the rest of
/// the line. So the parts after the name are found from the right.
fn parse(line: &str) -> Option<Packet> {
    let (head, body) = match (line.rfind(") IP "), line.rfind(") IP6 ")) {
        (Some(i), None) => (&line[..i], &line[i + 5..]),
        (None, Some(i)) => (&line[..i], &line[i + 6..]),
        (Some(a), Some(b)) if a > b => (&line[..a], &line[a + 5..]),
        (Some(_), Some(b)) => (&line[..b], &line[b + 6..]),
        (None, None) => return None,
    };
    let (who, out) = match head.strip_suffix(", out") {
        Some(w) => (w, true),
        None => (head.strip_suffix(", in")?, false),
    };
    // Working on behalf of another program: keep the one with the socket.
    let who = who.rsplit_once(", eproc ").map_or(who, |(w, _)| w);
    let pid = who
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .filter(|p| *p > 0 && who.contains(", proc "));
    let (from, rest) = body.split_once(" > ")?;
    let (to, rest) = rest.split_once(": Flags [")?;
    let (flags, rest) = rest.split_once(']')?;
    let seq = rest.strip_prefix(", seq ").and_then(|r| {
        let n = r.split(',').next()?;
        n.rsplit(':').next()?.trim().parse().ok()
    });
    Some(Packet {
        out,
        pid,
        from: endpoint(from)?,
        to: endpoint(to)?,
        syn: flags.contains('S'),
        ack: flags.contains('.'),
        end: flags.contains('F') || flags.contains('R'),
        seq,
    })
}

struct Flow {
    pid: Option<i32>,
    opened: i64,
    first_seq: Option<u32>,
    answered: bool,
    told: Option<i64>,
    /// Same addresses and ports as one we still remember: a new connection
    /// all the same.
    again: bool,
    closed: Option<i64>,
    bytes: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Connection { conn: Conn, ts: i64 },
    Sent { pid: i32, bytes: u64, ts: i64 },
}

#[derive(Default)]
pub struct Flows {
    /// (local, remote) → connection
    map: HashMap<(String, String), Flow>,
    /// Connections whose program macOS didn't name.
    pub unnamed: u64,
}

impl Flows {
    pub fn packet(&mut self, line: &str, now: i64) {
        let Some(p) = parse(line) else { return };
        let (local, remote) = if p.out {
            (p.from, p.to)
        } else {
            (p.to, p.from)
        };
        if is_local(&remote) {
            return;
        }
        let key = (local, remote);
        if p.out && p.syn && !p.ack {
            let old = self.map.get(&key);
            let resent = old.is_some_and(|f| f.closed.is_none() && f.first_seq == p.seq);
            let again = old.is_some_and(|f| f.told.is_some() || f.again);
            if !resent && self.map.len() < MAX {
                self.map.insert(
                    key,
                    Flow {
                        pid: p.pid,
                        opened: now,
                        first_seq: p.seq,
                        answered: false,
                        told: None,
                        again,
                        closed: None,
                        bytes: None,
                    },
                );
            }
            return;
        }
        let Some(f) = self.map.get_mut(&key) else {
            return;
        };
        if p.out {
            f.pid = f.pid.or(p.pid);
        } else if p.syn && p.ack {
            f.answered = true;
        }
        if p.end {
            f.closed.get_or_insert(now);
            if let (true, None, Some(a), Some(b)) = (p.out, f.bytes, f.first_seq, p.seq) {
                f.bytes = Some(b.wrapping_sub(a).wrapping_sub(1));
            }
        }
    }

    /// What is ready to be reported.
    pub fn due(&mut self, now: i64, shared: &mut Shared) -> Vec<Seen> {
        let mut out = vec![];
        let mut unnamed = 0;
        self.map.retain(|(local, remote), f| {
            if !f.answered {
                // Refused or unanswered: nothing was sent.
                return f.closed.is_none() && now - f.opened < FORGET_MS;
            }
            if f.told.is_none() {
                if now - f.opened < HOLD_MS {
                    return true;
                }
                let Some(pid) = f.pid else {
                    unnamed += 1;
                    return false;
                };
                let conn = Conn {
                    pid,
                    proto: "tcp",
                    local: local.clone(),
                    remote: remote.clone(),
                };
                f.told = Some(now);
                if shared.first(&conn, now) || f.again {
                    out.push(Seen::Connection { conn, ts: f.opened });
                }
                return true;
            }
            let Some(closed) = f.closed else {
                return now - f.opened < FORGET_MS;
            };
            if now - closed < NETTOP_MS {
                return true;
            }
            let pid = f.pid.unwrap_or_default();
            // Long closed, so lsof can't list it any more: the next one with
            // the same addresses and ports is news.
            shared.reported.remove(&Conn {
                pid,
                proto: "tcp",
                local: local.clone(),
                remote: remote.clone(),
            });
            let counted = shared.sent_since(pid, f.opened);
            if let (false, Some(b @ 1..)) = (counted, f.bytes) {
                out.push(Seen::Sent {
                    pid,
                    bytes: b.into(),
                    ts: closed,
                });
            }
            false
        });
        self.unnamed += unnamed;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: &str = "20:36:59.11 (en0, proc curl:77, out) IP6 2001:db8::5.55284 > 2001:db8:1::9.443: Flags [SEW], seq 4294967290, win 65535, options [mss 1420], length 0";
    const ANSWER: &str = "20:36:59.12 (en0, in) IP6 2001:db8:1::9.443 > 2001:db8::5.55284: Flags [S.E], seq 5, ack 4294967291, win 9, length 0";
    // 4294967290 + 1 + 3400, past the 32-bit limit
    const CLOSE: &str = "20:36:59.13 (en0, proc curl:77, out) IP6 2001:db8::5.55284 > 2001:db8:1::9.443: Flags [F.], seq 3395, ack 9, win 9, length 0";

    fn conn() -> Conn {
        Conn {
            pid: 77,
            proto: "tcp",
            local: "[2001:db8::5]:55284".into(),
            remote: "[2001:db8:1::9]:443".into(),
        }
    }

    fn short() -> Flows {
        let mut f = Flows::default();
        f.packet(OPEN, 1000);
        f.packet(ANSWER, 1010);
        f.packet(CLOSE, 1020);
        f
    }

    #[test]
    fn a_connection_of_20_ms_is_reported_with_its_size() {
        let (mut f, mut s) = (short(), Shared::default());
        assert!(f.due(1500, &mut s).is_empty(), "held back");
        assert_eq!(
            f.due(2000, &mut s),
            [Seen::Connection {
                conn: conn(),
                ts: 1000
            }]
        );
        assert!(!s.first(&conn(), 2100), "lsof won't repeat it");
        assert!(f.due(3000, &mut s).is_empty(), "nettop may still count it");
        assert_eq!(
            f.due(3600, &mut s),
            [Seen::Sent {
                pid: 77,
                bytes: 3400,
                ts: 1020
            }]
        );
        assert!(f.map.is_empty());
    }

    #[test]
    fn bytes_are_not_counted_twice() {
        for nettop_at in [1500, 2500] {
            let (mut f, mut s) = (short(), Shared::default());
            s.nettop(77, nettop_at);
            assert_eq!(f.due(2100, &mut s).len(), 1);
            assert!(f.due(3600, &mut s).is_empty());
        }
        // what it reported before the connection opened doesn't count
        let (mut f, mut s) = (short(), Shared::default());
        s.nettop(77, 900);
        f.due(2100, &mut s);
        assert_eq!(f.due(3600, &mut s).len(), 1);
        // lsof saw the connection first
        let (mut f, mut s) = (short(), Shared::default());
        s.first(&conn(), 1100);
        assert!(f.due(2000, &mut s).is_empty());
    }

    #[test]
    fn the_same_ports_again_are_a_new_connection() {
        let count = |v: Vec<Seen>| {
            v.iter()
                .filter(|s| matches!(s, Seen::Connection { .. }))
                .count()
        };
        // 2.5 s: the first is remembered until 1020 + NETTOP_MS. 5 s: it isn't.
        for second in [2500, 5000] {
            let (mut f, mut s) = (short(), Shared::default());
            assert_eq!(count(f.due(2000, &mut s)), 1);
            if second > 4000 {
                f.due(4000, &mut s);
            }
            f.packet(&OPEN.replace("4294967290", "7"), second);
            f.packet(ANSWER, second + 10);
            assert_eq!(count(f.due(second + HOLD_MS, &mut s)), 1, "{second}");
        }
        // The same opening packet sent again is still one connection
        let (mut f, mut s) = (Flows::default(), Shared::default());
        f.packet(OPEN, 1000);
        f.packet(OPEN, 1500);
        f.packet(ANSWER, 1510);
        assert_eq!(count(f.due(2100, &mut s)), 1);
    }

    #[test]
    fn size_is_known_when_the_server_closes_first() {
        let (mut f, mut s) = (Flows::default(), Shared::default());
        f.packet(OPEN, 1000);
        f.packet(ANSWER, 1010);
        f.packet(&ANSWER.replace("[S.E]", "[F.]"), 1015);
        f.packet(CLOSE, 1020);
        f.due(2000, &mut s);
        assert!(matches!(
            f.due(3600, &mut s)[..],
            [Seen::Sent { bytes: 3400, .. }]
        ));
    }

    #[test]
    fn what_was_reported_is_forgotten_after_a_while() {
        let mut s = Shared::default();
        assert!(s.first(&conn(), 0));
        s.nettop(77, 0);
        s.forget(FORGET_MS - 1);
        assert!(!s.first(&conn(), 0));
        s.forget(FORGET_MS);
        assert!(s.reported.is_empty() && s.sent.is_empty());
    }

    #[test]
    fn attempts_that_failed_or_have_no_program() {
        let mut s = Shared::default();
        let mut f = Flows::default();
        f.packet(OPEN, 1000);
        f.packet(
            "x (en0, in) IP6 2001:db8:1::9.443 > 2001:db8::5.55284: Flags [R.], seq 0, ack 4294967291, win 0, length 0",
            1010,
        );
        assert!(f.due(5000, &mut s).is_empty(), "refused: nothing was sent");
        assert!(f.map.is_empty());
        f.packet(&OPEN.replace("proc curl:77, ", ""), 6000);
        f.packet(ANSWER, 6010);
        assert!(f.due(8000, &mut s).is_empty(), "never guess");
        assert_eq!(f.unnamed, 1);
    }

    #[test]
    fn program_names_cannot_fake_the_line() {
        let pid = |name: &str| {
            parse(&OPEN.replace("curl", name)).map(|p| (p.pid, p.from == conn().local))
        };
        for name in [
            "a:1, out) IP x",
            "a, eproc b:1",
            ") IP6 ",
            "proc x:9",
            "é:",
            "",
        ] {
            assert!(
                matches!(pid(name), Some((Some(77) | None, true))),
                "{name}: {:?}",
                pid(name)
            );
        }
        for junk in [
            "",
            ") IP ",
            "(en0, out) IP a > b: Flags [",
            "(, in) IP6 > : Flags []",
        ] {
            assert_eq!(parse(junk), None, "{junk}");
        }
    }

    #[test]
    fn other_traffic() {
        let mut f = Flows::default();
        // inside this Mac
        f.packet("x (lo0, proc a:5, out) IP 127.0.0.1.5 > 127.0.0.1.80: Flags [S], seq 1, win 1, length 0", 0);
        // someone connecting to this Mac, and a connection already open
        f.packet(&ANSWER.replace("S.E", "S"), 0);
        f.packet(CLOSE, 0);
        assert!(f.map.is_empty());
        for i in 0..MAX + 50 {
            f.packet(
                &format!("x (en0, proc a:5, out) IP 192.0.2.1.5 > 198.51.{}.{}.80: Flags [S], seq 1, win 1", i / 250, i % 250),
                0,
            );
        }
        assert_eq!(f.map.len(), MAX, "bounded");
        f.due(FORGET_MS, &mut Shared::default());
        assert!(f.map.is_empty());
    }
}
