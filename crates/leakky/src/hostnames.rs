//! In-memory map from IP address to website name, filled by the `names`
//! sensor (DNS answers and TLS server names seen locally).
//!
//! Kept in memory only: the full map would be a browsing history. A name
//! reaches the database only as part of a stored (flagged) network event.

use lk_schema::TsMs;
use std::collections::HashMap;

/// Bound on remembered addresses (a busy browser session sees a few
/// thousand); the least recently seen are forgotten first.
const MAX: usize = 20_000;
/// Names older than this are not trusted (addresses get reused).
const TTL_MS: TsMs = 6 * 3_600_000;

#[derive(Default)]
pub struct HostCache {
    map: HashMap<String, (String, TsMs, bool)>,
}

/// `1.2.3.4:443` / `[2606:4700::1]:443` / bare address → bare address.
pub fn addr_of(remote: &str) -> &str {
    let r = remote.trim();
    if let Some(rest) = r.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match r.rsplit_once(':') {
        // IPv4 with port (an IPv6 address without brackets has many colons)
        Some((a, p)) if !a.contains(':') && p.parse::<u16>().is_ok() => a,
        _ => r,
    }
}

impl HostCache {
    /// Record that `ip` belongs to `host`. A name from a TLS handshake is
    /// the one the app actually asked for, so it beats a DNS answer.
    pub fn insert(&mut self, ip: &str, host: &str, from_tls: bool, now: TsMs) {
        if let Some((_, t, tls)) = self.map.get(ip) {
            if *tls && !from_tls && now - t < TTL_MS {
                return;
            }
        }
        self.map
            .insert(ip.to_owned(), (host.to_owned(), now, from_tls));
        if self.map.len() > MAX {
            let mut by_age: Vec<(TsMs, String)> =
                self.map.iter().map(|(k, v)| (v.1, k.clone())).collect();
            by_age.sort_unstable();
            for (_, k) in by_age.into_iter().take(MAX / 10) {
                self.map.remove(&k);
            }
        }
    }

    pub fn lookup(&self, remote: &str, now: TsMs) -> Option<&str> {
        self.map
            .get(addr_of(remote))
            .filter(|(_, t, _)| now - t < TTL_MS)
            .map(|(h, _, _)| h.as_str())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(addr_of("1.2.3.4:443"), "1.2.3.4");
        assert_eq!(addr_of("[2606:4700::1]:443"), "2606:4700::1");
        assert_eq!(addr_of("2606:4700::1"), "2606:4700::1");
        assert_eq!(addr_of("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn lookups_prefer_tls_and_expire() {
        let mut c = HostCache::default();
        c.insert("142.250.1.1", "youtube-ui.l.google.com", false, 0);
        assert_eq!(
            c.lookup("142.250.1.1:443", 1),
            Some("youtube-ui.l.google.com")
        );
        c.insert("142.250.1.1", "www.youtube.com", true, 2);
        c.insert("142.250.1.1", "other.google.com", false, 3);
        assert_eq!(
            c.lookup("142.250.1.1:443", 4),
            Some("www.youtube.com"),
            "TLS name kept"
        );
        assert_eq!(c.lookup("142.250.1.1:443", TTL_MS + 10), None, "expired");
        assert_eq!(c.lookup("9.9.9.9:443", 4), None);
    }

    #[test]
    fn bounded() {
        let mut c = HostCache::default();
        for i in 0..(MAX + 100) {
            c.insert(
                &format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255),
                "x.example",
                false,
                i as TsMs,
            );
        }
        assert!(c.len() <= MAX);
        assert_eq!(
            c.lookup("10.0.0.0", MAX as TsMs),
            None,
            "oldest forgotten first"
        );
    }
}
