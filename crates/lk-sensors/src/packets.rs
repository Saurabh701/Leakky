//! `names` sensor on Linux: the same two things as on macOS (see names.rs),
//! DNS answers and the names at the start of secure connections, without
//! needing tcpdump.
//!
//! The kernel copies only those packets to Leakky, on all networks. Of each,
//! only the name and its addresses are read.
//!
//! Only opening the socket needs Linux, so the rest is tested everywhere.

use crate::names::{clean_host, parse_sni};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A packet, from its IP header on → (address, website name, where from).
pub fn names_in(p: &[u8]) -> Vec<(IpAddr, String, &'static str)> {
    let Some((protocol, to, data)) = open(p) else {
        return vec![];
    };
    let port = |at: usize| Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    match protocol {
        17 if port(0) == Some(53) => dns(data.get(8..).unwrap_or_default())
            .into_iter()
            .map(|(ip, host)| (ip, host, "dns"))
            .collect(),
        6 if port(2) == Some(443) => {
            let header = data.get(12).map_or(0, |b| usize::from(b >> 4) * 4);
            let hello = data.get(header..).unwrap_or_default();
            parse_sni(hello)
                .map(|host| (to, host, "tls"))
                .into_iter()
                .collect()
        }
        _ => vec![],
    }
}

/// IP header → (protocol, destination, what's inside).
fn open(p: &[u8]) -> Option<(u8, IpAddr, &[u8])> {
    match p.first()? >> 4 {
        4 => {
            let header = usize::from(p[0] & 15) * 4;
            let to: [u8; 4] = p.get(16..20)?.try_into().ok()?;
            Some((p[9], Ipv4Addr::from(to).into(), p.get(header..)?))
        }
        6 => {
            let to: [u8; 16] = p.get(24..40)?.try_into().ok()?;
            Some((p[6], Ipv6Addr::from(to).into(), p.get(40..)?))
        }
        _ => None,
    }
}

/// A DNS answer → its addresses, with the name that was asked for: the one a
/// person recognises, before any aliases.
fn dns(b: &[u8]) -> Vec<(IpAddr, String)> {
    read_dns(b).unwrap_or_default()
}

fn read_dns(b: &[u8]) -> Option<Vec<(IpAddr, String)>> {
    let int = |at: usize| Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]));
    // an answer, without an error, to one question
    if int(2)? & 0x800f != 0x8000 || int(4)? != 1 {
        return None;
    }
    let mut at = 12;
    let mut asked = vec![];
    loop {
        let n = usize::from(*b.get(at)?);
        at += 1;
        if n == 0 {
            break;
        }
        if n > 63 || asked.len() > 253 {
            return None;
        }
        asked.extend(b.get(at..at + n)?);
        asked.push(b'.');
        at += n;
    }
    let asked = clean_host(std::str::from_utf8(&asked).ok()?)?;
    at += 4; // question type and class
    let mut out = vec![];
    for _ in 0..int(6)?.min(64) {
        // The name this answer is about: labels, or a pointer to some.
        loop {
            let Some(&n) = b.get(at) else {
                return Some(out); // cut short
            };
            at += 1;
            match n {
                0 => break,
                1..=63 => at += usize::from(n),
                _ => {
                    at += 1;
                    break;
                }
            }
        }
        let (Some(kind), Some(len)) = (int(at), int(at + 8)) else {
            break;
        };
        let Some(data) = b.get(at + 10..at + 10 + usize::from(len)) else {
            break;
        };
        at += 10 + data.len();
        let ip = match (kind, data.len()) {
            (1, 4) => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
            (28, 16) => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
            _ => None,
        };
        out.extend(ip.map(|ip| (ip, asked.clone())));
    }
    Some(out)
}

#[cfg(any(target_os = "linux", test))]
/// Which packets the kernel hands over: (code, if true go to, if not, value).
/// "Go to" is a line here; the kernel wants the distance.
#[rustfmt::skip]
const FILTER: [(u16, u8, u8, u32); 36] = {
    // load a byte / two, at a place / after the header; first header length
    const B: u16 = 0x30;
    const H: u16 = 0x28;
    const B_X: u16 = 0x50;
    const H_X: u16 = 0x48;
    const LEN_X: u16 = 0xb1;
    const EQ: u16 = 0x15;
    const ANY: u16 = 0x45;
    const SHR: u16 = 0x74;
    const AND: u16 = 0x54;
    const ADD_X: u16 = 0x0c;
    const TO_X: u16 = 0x07;
    const RET: u16 = 0x06;
    const YES: u8 = 34;
    const NO: u8 = 35;
    [
        /*  0 */ (B, 0, 0, 0),
        /*  1 */ (SHR, 0, 0, 4),
        /*  2 */ (EQ, 3, 20, 4),
        // IPv4, not a later piece of a packet
        /*  3 */ (H, 0, 0, 6),
        /*  4 */ (ANY, NO, 5, 0x1fff),
        /*  5 */ (LEN_X, 0, 0, 0),
        /*  6 */ (B, 0, 0, 9),
        /*  7 */ (EQ, 8, 10, 17),
        /*  8 */ (H_X, 0, 0, 0),
        /*  9 */ (EQ, YES, NO, 53),
        /* 10 */ (EQ, 11, NO, 6),
        /* 11 */ (H_X, 0, 0, 2),
        /* 12 */ (EQ, 13, NO, 443),
        /* 13 */ (B_X, 0, 0, 12),
        /* 14 */ (AND, 0, 0, 0xf0),
        /* 15 */ (SHR, 0, 0, 2),
        /* 16 */ (ADD_X, 0, 0, 0),
        /* 17 */ (TO_X, 0, 0, 0),
        /* 18 */ (B_X, 0, 0, 0),
        /* 19 */ (EQ, YES, NO, 0x16),
        // IPv6
        /* 20 */ (EQ, 21, NO, 6),
        /* 21 */ (B, 0, 0, 6),
        /* 22 */ (EQ, 23, 25, 17),
        /* 23 */ (H, 0, 0, 40),
        /* 24 */ (EQ, YES, NO, 53),
        /* 25 */ (EQ, 26, NO, 6),
        /* 26 */ (H, 0, 0, 42),
        /* 27 */ (EQ, 28, NO, 443),
        /* 28 */ (B, 0, 0, 52),
        /* 29 */ (AND, 0, 0, 0xf0),
        /* 30 */ (SHR, 0, 0, 2),
        /* 31 */ (TO_X, 0, 0, 0),
        /* 32 */ (B_X, 0, 0, 40),
        /* 33 */ (EQ, YES, NO, 0x16),
        /* 34 */ (RET, 0, 0, 4096),
        /* 35 */ (RET, 0, 0, 0),
    ]
};

#[cfg(target_os = "linux")]
pub use live::NamesSensor;

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::{names::seen, Check, EventTx, Sensor, HEARTBEAT};
    use lk_schema::Source;
    use std::fs::File;
    use std::io::{Error, ErrorKind, Read};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;
    use tokio::task::JoinHandle;

    pub struct NamesSensor;

    /// A socket that gets copies of the packets `FILTER` lets through.
    #[allow(unsafe_code)]
    fn listen() -> std::io::Result<AsyncFd<File>> {
        let filter: Vec<libc::sock_filter> = FILTER
            .iter()
            .enumerate()
            .map(|(i, &(code, yes, no, k))| {
                let jump = matches!(code, 0x15 | 0x45);
                let far = |to: u8| if jump { to - i as u8 - 1 } else { 0 };
                libc::sock_filter {
                    code,
                    jt: far(yes),
                    jf: far(no),
                    k,
                }
            })
            .collect();
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        let check = |r: i32| {
            if r < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(r)
            }
        };
        // SAFETY: plain system calls. `program`, `filter` and `address` live
        // until the calls return, with their real sizes; the new descriptor
        // is owned by `fd` alone. `File` keeps its descriptor for as long as
        // it exists, as `AsyncFd` needs.
        unsafe {
            // Without a protocol it gets nothing until it's bound, by when the
            // filter is there.
            let kind = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
            let fd = OwnedFd::from_raw_fd(check(libc::socket(libc::AF_PACKET, kind, 0))?);
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const program).cast(),
                size_of_val(&program) as u32,
            ))?;
            let mut address: libc::sockaddr_ll = std::mem::zeroed();
            address.sll_family = libc::AF_PACKET as u16;
            address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            check(libc::bind(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                size_of_val(&address) as u32,
            ))?;
            Ok(AsyncFd::register(File::from(fd))?)
        }
    }

    impl Sensor for NamesSensor {
        fn name(&self) -> &'static str {
            "names"
        }

        fn check(&self) -> Vec<Check> {
            vec![]
        }

        fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async move {
                let socket = listen()?;
                let mut buf = vec![0u8; 4096];
                let mut count = 0u64;
                let mut tick = tokio::time::interval(HEARTBEAT);
                loop {
                    tokio::select! {
                        guard = socket.readable() => {
                            let mut guard = guard?;
                            let n = match guard.get_inner().read(&mut buf) {
                                Ok(n) => n,
                                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                    guard.clear_ready();
                                    continue;
                                }
                                // A network that went away says so once.
                                Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => continue,
                                Err(e) => return Err(e.into()),
                            };
                            for (ip, host, via) in names_in(&buf[..n]) {
                                count += 1;
                                if tx.send(seen(ip.to_string(), host, via)).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        _ = tick.tick() => {
                            let text = format!("{count} names seen in the last {} s", HEARTBEAT.as_secs());
                            count = 0;
                            if tx.send(crate::health_event(Source::Names, "ok", text)).await.is_err() {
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
    use crate::names::tests::client_hello;

    fn answer(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![0, 7, 0x81, 0x80, 0, 1, 0, records.len() as u8, 0, 0, 0, 0];
        b.extend(b"\x03API\x07example\x03org\0\0\x01\0\x01");
        for (kind, data) in records {
            b.extend([0xc0, 12]); // "the name above"
            b.extend(kind.to_be_bytes());
            b.extend([0, 1, 0, 0, 0, 60]);
            b.extend((data.len() as u16).to_be_bytes());
            b.extend(*data);
        }
        b
    }

    fn udp(from: u16, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1];
        p.extend([10, 0, 0, 5]);
        p.extend(from.to_be_bytes());
        p.extend([200, 1, 0, 0, 0, 0]);
        p.extend(data);
        p
    }

    #[test]
    fn dns_answers() {
        let alias = b"\x03www\xc0\x10";
        let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = answer(&[(5, alias), (1, &[203, 0, 113, 9]), (28, &v6)]);
        let host = "api.example.org".to_owned();
        assert_eq!(
            names_in(&udp(53, &b)),
            [
                ("203.0.113.9".parse().unwrap(), host.clone(), "dns"),
                ("2001:db8::1".parse().unwrap(), host, "dns")
            ]
        );
        assert!(names_in(&udp(54, &b)).is_empty(), "not from a DNS server");
        let mut question = b.clone();
        question[2] = 1;
        assert!(names_in(&udp(53, &question)).is_empty());
        // cut short or damaged, it never panics
        for n in 0..b.len() {
            names_in(&udp(53, &b[..n]));
            for x in [0, 63, 0xff] {
                let mut bad = b.clone();
                bad[n] = x;
                names_in(&udp(53, &bad));
            }
        }
    }

    #[test]
    fn secure_connections() {
        let p = client_hello("www.example.com"); // to 1.2.3.4:443
        let to: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(names_in(&p), [(to, "www.example.com".into(), "tls")]);
        // the same over IPv6
        let mut six = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        six.extend([0; 31]);
        six.push(1);
        six.extend(&p[20..]);
        let to: IpAddr = "::1".parse().unwrap();
        assert_eq!(names_in(&six), [(to, "www.example.com".into(), "tls")]);
        for n in 0..p.len() {
            names_in(&p[..n]);
        }
    }

    /// What the kernel does with `FILTER`.
    fn passes(p: &[u8]) -> bool {
        let (mut a, mut x, mut at) = (0u32, 0u32, 0usize);
        loop {
            let (code, yes, no, k) = FILTER[at];
            let byte = |i: u32| p.get(i as usize).map(|b| u32::from(*b));
            let two = |i: u32| Some(byte(i)? << 8 | byte(i + 1)?);
            at += 1;
            let loaded = match code {
                0x30 => byte(k),
                0x28 => two(k),
                0x50 => byte(x + k),
                0x48 => two(x + k),
                0xb1 => {
                    x = (byte(k).unwrap() & 15) * 4;
                    Some(a)
                }
                0x15 | 0x45 => {
                    let hit = if code == 0x15 { a == k } else { a & k != 0 };
                    let to = usize::from(if hit { yes } else { no });
                    assert!(to >= at, "only forwards");
                    at = to;
                    Some(a)
                }
                0x74 => Some(a >> k),
                0x54 => Some(a & k),
                0x0c => Some(a + x),
                0x07 => {
                    x = a;
                    Some(a)
                }
                0x06 => return k > 0,
                _ => unreachable!(),
            };
            match loaded {
                Some(v) => a = v,
                None => return false, // past the end
            }
        }
    }

    #[test]
    fn only_those_packets_are_copied() {
        let hello = client_hello("www.example.com");
        assert!(passes(&hello));
        assert!(passes(&udp(53, &answer(&[]))));
        assert!(!passes(&udp(54, &answer(&[]))));
        let mut other = hello.clone();
        other[40] = 0x17; // what's sent once the connection is secure
        assert!(!passes(&other));
        let mut later_piece = udp(53, &answer(&[]));
        later_piece[7] = 9;
        assert!(!passes(&later_piece));
        let mut six = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        six.extend([0; 32]);
        six.extend(&hello[20..]);
        assert!(passes(&six));
        six[43] = 80;
        assert!(!passes(&six));
        six[6] = 17;
        six[40..42].copy_from_slice(&53u16.to_be_bytes());
        assert!(passes(&six));
        assert!(!passes(&[0x45]));
        assert!(!passes(b""));
    }
}
