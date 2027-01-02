//! `names` sensor: which website name an IP address belongs to, learned
//! locally, without sending anything.
//!
//! Leakky must not make network connections of its own, so it can't ask a
//! DNS server. Instead it reads, with Apple's `tcpdump` on all interfaces
//! (`pktap`), two things the Mac already does:
//!
//! - **DNS answers** ("youtube.com is 142.250.x.x").
//! - **TLS ClientHello SNI**: the name an app puts at the start of each
//!   secure connection. This works even when an app uses encrypted DNS.
//!
//! Only those two fields are read. Results are emitted as `HostnameSeen`
//! events; the daemon keeps them in memory to name connections and never
//! stores them on their own (they'd add up to a browsing history).

use crate::{now_ms, Check, CheckStatus, EventTx, Sensor};
use lk_schema::{Event, EventKind, ProcessRef, Source};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::task::JoinHandle;

pub const TCPDUMP: &str = "/usr/sbin/tcpdump";

/// TLS handshake records (0x16) in TCP payloads to port 443: one
/// ClientHello per connection, so this sees very little traffic.
const TLS_FILTER: &str = "tcp dst port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16";
/// DNS answers coming back to the Mac.
const DNS_FILTER: &str = "udp src port 53";

#[derive(Default)]
pub struct NamesSensor;

/// A plausible host name (what we'd show a person): letters, digits, `-`,
/// `.`, `_`, at least one dot, bounded length.
fn host_ok(h: &str) -> bool {
    (3..=253).contains(&h.len())
        && h.contains('.')
        && !h.ends_with(".arpa")
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

pub(crate) fn clean_host(h: &str) -> Option<String> {
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    host_ok(&h).then_some(h)
}

/// `tcpdump -vv` DNS answer line → (address, queried name) pairs. The queried
/// name is what the program asked for (before any CNAMEs), which is the name
/// a person recognises.
pub fn parse_dns_line(line: &str) -> Vec<(String, String)> {
    let Some(q) = line.find(" q: ") else {
        return vec![];
    };
    let mut toks = line[q + 4..].split_whitespace();
    let (Some(qtype), Some(qname)) = (toks.next(), toks.next()) else {
        return vec![];
    };
    if !qtype.ends_with('?') {
        return vec![];
    }
    let Some(name) = clean_host(qname) else {
        return vec![];
    };
    let rest: Vec<&str> = toks.collect();
    let mut out = vec![];
    for w in rest.windows(2) {
        if matches!(w[0], "A" | "AAAA") {
            let ip = w[1].trim_end_matches(',');
            if let Ok(addr) = ip.parse::<IpAddr>() {
                out.push((addr.to_string(), name.clone()));
            }
        }
    }
    out
}

/// Destination address of a tcpdump header line
/// (`… IP 10.0.0.5.51000 > 1.2.3.4.443: Flags …`, or IPv6 `… > 2606:4700::1.443: …`).
pub fn parse_dst(line: &str) -> Option<String> {
    let after = &line[line.find(" > ")? + 3..];
    let tok = after.split_whitespace().next()?.trim_end_matches(':');
    let (addr, _port) = tok.rsplit_once('.')?;
    addr.parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// `\t0x0010:  4500 0034 …` → bytes.
pub fn parse_hex_line(line: &str, out: &mut Vec<u8>) -> bool {
    let t = line.trim_start();
    let Some(rest) = t.strip_prefix("0x") else {
        return false;
    };
    let Some((_, hex)) = rest.split_once(':') else {
        return false;
    };
    for group in hex.split_whitespace() {
        if group.len() % 2 != 0 || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            break;
        }
        for i in (0..group.len()).step_by(2) {
            if let Ok(b) = u8::from_str_radix(&group[i..i + 2], 16) {
                out.push(b);
            }
        }
    }
    true
}

/// Server name from the first TLS ClientHello in `pkt`. The header layout
/// before it doesn't matter: we look for the record start
/// (`16 03 0x .. .. 01`) and parse from there, bounds-checked throughout.
pub fn parse_sni(pkt: &[u8]) -> Option<String> {
    let start = pkt
        .windows(6)
        .position(|w| w[0] == 0x16 && w[1] == 0x03 && w[2] <= 0x04 && w[5] == 0x01)?;
    let h = &pkt[start + 5..]; // handshake
    let rd = |i: usize, n: usize| h.get(i..i + n);
    let u16at = |i: usize| rd(i, 2).map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])));
    // type(1) len(3) version(2) random(32)
    let mut i = 1 + 3 + 2 + 32;
    i += 1 + usize::from(*h.get(i)?); // session id
    i += 2 + u16at(i)?; // cipher suites
    i += 1 + usize::from(*h.get(i)?); // compression methods
    let ext_end = (i + 2 + u16at(i)?).min(h.len());
    i += 2;
    while i + 4 <= ext_end {
        let typ = u16at(i)?;
        let len = u16at(i + 2)?;
        let body = rd(i + 4, len)?;
        if typ == 0 {
            // server_name: list len(2), type(1) = 0 host_name, len(2), name
            let n = usize::from(u16::from_be_bytes([*body.get(3)?, *body.get(4)?]));
            if *body.get(2)? != 0 {
                return None;
            }
            let name = std::str::from_utf8(body.get(5..5 + n)?).ok()?;
            return clean_host(name);
        }
        i += 4 + len;
    }
    None
}

pub(crate) fn seen(ip: String, host: String, via: &str) -> Event {
    Event {
        v: lk_schema::SCHEMA_VERSION,
        ts: now_ms(),
        source: Source::Names,
        process: ProcessRef {
            pid: std::process::id() as i32,
            ..Default::default()
        },
        kind: EventKind::HostnameSeen {
            ip,
            host,
            via: via.into(),
        },
        attribution: None,
    }
}

fn tcpdump(filter: &str, hex: bool) -> Command {
    let mut c = Command::new(TCPDUMP);
    // -n: never resolve names ourselves (no network traffic of our own);
    // -l: line-buffered; -s: enough for a DNS answer / ClientHello.
    c.args(["-n", "-l", "-i", "pktap,all", "-s", "1500"]);
    if hex {
        c.arg("-x");
    } else {
        // DNS answers include the question (the name asked for) only at -vv.
        c.arg("-vv");
    }
    c.arg(filter)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    c
}

/// One capture until tcpdump exits.
async fn capture(tx: &EventTx, tls: bool, count: &AtomicU64) -> anyhow::Result<()> {
    let mut child = tcpdump(if tls { TLS_FILTER } else { DNS_FILTER }, tls).spawn()?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
    let mut lines = BufReader::new(out).lines();
    let mut dst: Option<String> = None;
    let mut bytes: Vec<u8> = Vec::with_capacity(1500);
    while let Some(line) = lines.next_line().await? {
        if tls {
            if parse_hex_line(&line, &mut bytes) {
                // Read the name as soon as enough of the handshake has
                // arrived, not when the next packet does: by then the
                // connection may already have been recorded without a name.
                if dst.is_some() {
                    if let Some(host) = parse_sni(&bytes) {
                        let ip = dst.take().unwrap_or_default();
                        bytes.clear();
                        count.fetch_add(1, Ordering::Relaxed);
                        if tx.send(seen(ip, host, "tls")).await.is_err() {
                            break;
                        }
                    }
                }
                if bytes.len() > 4096 {
                    bytes.clear(); // never buffer more than a handshake
                }
                continue;
            }
            // a new packet header
            bytes.clear();
            dst = parse_dst(&line);
        } else {
            for (ip, host) in parse_dns_line(&line) {
                count.fetch_add(1, Ordering::Relaxed);
                if tx.send(seen(ip, host, "dns")).await.is_err() {
                    break;
                }
            }
        }
    }
    child.wait().await?;
    anyhow::bail!("tcpdump exited")
}

impl Sensor for NamesSensor {
    fn name(&self) -> &'static str {
        "names"
    }

    fn check(&self) -> Vec<Check> {
        vec![Check::cond(
            "tcpdump present",
            std::path::Path::new(TCPDUMP).exists(),
            CheckStatus::Warn,
            "without it, network destinations are shown as addresses, not website names",
        )]
    }

    fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
        tokio::spawn(async move {
            let count = Arc::new(AtomicU64::new(0));
            let problem: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
            for tls in [false, true] {
                let (tx, count, problem) = (tx.clone(), count.clone(), problem.clone());
                tokio::spawn(async move {
                    let mut backoff = Duration::from_secs(1);
                    loop {
                        let started = std::time::Instant::now();
                        if let Err(e) = capture(&tx, tls, &count).await {
                            if tx.is_closed() {
                                return;
                            }
                            let what = if tls {
                                "secure-connection names"
                            } else {
                                "DNS answers"
                            };
                            *problem.lock().unwrap() =
                                Some(format!("reading {what} stopped ({e})"));
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = if started.elapsed() > Duration::from_secs(300) {
                            Duration::from_secs(1)
                        } else {
                            (backoff * 2).min(Duration::from_secs(60))
                        };
                    }
                });
            }
            let mut tick = tokio::time::interval(crate::HEARTBEAT);
            tick.tick().await;
            loop {
                tick.tick().await;
                let n = count.swap(0, Ordering::Relaxed);
                let ev = match problem.lock().unwrap().take() {
                    Some(p) => crate::health_event(
                        Source::Names,
                        "degraded",
                        format!("{p}: some destinations will show as addresses instead of website names"),
                    ),
                    None => crate::health_event(
                        Source::Names,
                        "ok",
                        format!("{n} names seen in the last {} s", crate::HEARTBEAT.as_secs()),
                    ),
                };
                if tx.send(ev).await.is_err() {
                    return Ok(());
                }
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn dns_answers() {
        let l = "    192.168.1.1.53 > 192.168.1.5.61234: [udp sum ok] 4321 q: A? www.youtube.com. 3/0/0 www.youtube.com. CNAME youtube-ui.l.google.com., youtube-ui.l.google.com. A 142.250.183.14, youtube-ui.l.google.com. A 142.250.183.46 (110)";
        assert_eq!(
            parse_dns_line(l),
            [
                ("142.250.183.14".into(), "www.youtube.com".into()),
                ("142.250.183.46".into(), "www.youtube.com".into())
            ]
        );
        let v6 = "    100.100.100.100.53 > 100.64.0.2.5353: 7 q: AAAA? api.github.com. 1/0/0 api.github.com. AAAA 2606:50c0:8000::154 (60)";
        assert_eq!(
            parse_dns_line(v6),
            [("2606:50c0:8000::154".into(), "api.github.com".into())]
        );
        // questions, reverse lookups and junk give nothing
        assert!(
            parse_dns_line("    10.0.0.5.5353 > 10.0.0.1.53: 99+ A? example.com. (29)").is_empty()
        );
        assert!(
            parse_dns_line("    x q: PTR? 4.3.2.1.in-addr.arpa. 1/0/0 PTR host.example.")
                .is_empty()
        );
        assert!(parse_dns_line("    x q: A? evil\"name;rm.com. 1/0/0 A 1.2.3.4").is_empty());
        assert!(parse_dns_line("    x q: A? good.com. 1/0/0 good.com. A notanip").is_empty());
    }

    #[test]
    fn header_destinations() {
        assert_eq!(
            parse_dst("12:00:01.5 IP 192.168.1.5.51000 > 104.18.32.7.443: Flags [P.], seq 1:518"),
            Some("104.18.32.7".into())
        );
        assert_eq!(
            parse_dst("12:00:01.5 IP6 2401:4900::1.51000 > 2606:4700::6810:2007.443: Flags [P.]"),
            Some("2606:4700::6810:2007".into())
        );
        assert_eq!(parse_dst("garbage"), None);
    }

    /// A real-shaped ClientHello for `example.com`, behind IPv4 + TCP headers.
    pub(crate) fn client_hello(name: &str) -> Vec<u8> {
        let mut sni = vec![0x00, 0x00]; // ext type server_name
        let list_len = (name.len() + 3) as u16;
        let ext_len = list_len + 2;
        sni.extend(ext_len.to_be_bytes());
        sni.extend(list_len.to_be_bytes());
        sni.push(0); // host_name
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name.as_bytes());
        let other_ext = [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]; // ec_point_formats
        let mut body = vec![0x03, 0x03];
        body.extend([0x11; 32]); // random
        body.push(0); // session id
        body.extend([0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend([0x01, 0x00]); // compression
        let exts_len = (other_ext.len() + sni.len()) as u16;
        body.extend(exts_len.to_be_bytes());
        body.extend(other_ext);
        body.extend(&sni);
        let mut hs = vec![0x01];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(&hs);
        let mut pkt = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 0x40, 6, 0, 0, 10, 0, 0, 5, 1, 2, 3, 4,
        ];
        pkt.extend([
            0xc6, 0x38, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        pkt.extend(rec);
        pkt
    }

    #[test]
    fn sni_from_a_client_hello() {
        assert_eq!(
            parse_sni(&client_hello("www.example.com")),
            Some("www.example.com".into())
        );
        assert_eq!(
            parse_sni(&client_hello("API.Example.ORG")),
            Some("api.example.org".into())
        );
        // a hex dump round-trip, as tcpdump -x prints it
        let pkt = client_hello("example.net");
        let mut bytes = vec![];
        for (n, chunk) in pkt.chunks(16).enumerate() {
            let groups: Vec<String> = chunk
                .chunks(2)
                .map(|p| p.iter().map(|b| format!("{b:02x}")).collect())
                .collect();
            assert!(parse_hex_line(
                &format!("\t0x{:04x}:  {}", n * 16, groups.join(" ")),
                &mut bytes
            ));
        }
        assert_eq!(bytes, pkt);
        assert_eq!(parse_sni(&bytes), Some("example.net".into()));
    }

    #[test]
    fn hostile_or_truncated_input_never_panics() {
        let good = client_hello("www.example.com");
        for cut in 0..good.len() {
            let _ = parse_sni(&good[..cut]);
        }
        // a lying length field
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 17] = 0xff;
        let _ = parse_sni(&bad);
        // random bytes
        let mut x: u64 = 0x1234_5678;
        for _ in 0..2000 {
            let v: Vec<u8> = (0..300)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let _ = parse_sni(&v);
            let _ = parse_dns_line(&String::from_utf8_lossy(&v));
        }
        // a non-name in SNI is ignored
        assert_eq!(parse_sni(&client_hello("bad name;x")), None);
    }
}
