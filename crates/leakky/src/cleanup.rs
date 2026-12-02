//! Daily clean-up: delete records past their retention, then shrink the
//! database file so the space actually goes back to the disk.
//!
//! Deleting rows (the hourly prune) only frees space *inside* the SQLite
//! file. Once a day this also compacts the file (`VACUUM`). It prefers the
//! night (02:00–06:00 local time), runs at the latest every 36 hours, and runs
//! straight away (at most hourly) when storage is low.

use lk_schema::TsMs;
use std::path::Path;

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// Why a clean-up runs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    Nightly,
    Overdue,
    LowStorage,
}

/// Decide whether to clean up now. `last` is the previous clean-up (None =
/// never), `started` when this daemon started, `local_hour` 0–23.
pub fn due(
    now: TsMs,
    last: Option<TsMs>,
    started: TsMs,
    local_hour: u32,
    storage_low: bool,
) -> Option<Due> {
    // Don't add load in the first 10 minutes after a start.
    if now - started < 10 * 60_000 {
        return None;
    }
    let since = last.map_or(i64::MAX, |l| now - l);
    if storage_low && since >= HOUR_MS {
        return Some(Due::LowStorage);
    }
    if since >= DAY_MS && (2..6).contains(&local_hour) {
        return Some(Due::Nightly);
    }
    if since >= DAY_MS + DAY_MS / 2 {
        return Some(Due::Overdue);
    }
    None
}

/// Local hour of day, via date(1) (no time-zone database in the binary).
pub fn local_hour() -> u32 {
    std::process::Command::new("/bin/date")
        .arg("+%H")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(12)
}

/// Shrinking rewrites the database through its WAL, so it needs about one
/// database-size of free disk (plus a margin). Otherwise only prune.
pub fn can_compact(free: Option<u64>, db_bytes: u64) -> bool {
    free.is_some_and(|f| f > db_bytes + (200 << 20))
}

pub fn mb(bytes: u64) -> String {
    format!("{:.0} MB", bytes as f64 / (1u64 << 20) as f64)
}

/// Total size of the database and its WAL.
pub fn db_size(db: &Path) -> u64 {
    ["", "-wal"]
        .iter()
        .filter_map(|sfx| {
            let mut p = db.as_os_str().to_owned();
            p.push(sfx);
            std::fs::metadata(p).ok().map(|m| m.len())
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: TsMs = 1_000_000_000_000;

    #[test]
    fn schedule() {
        let up = T0 + 60 * 60_000; // running for an hour
        assert_eq!(
            due(T0 + 60_000, None, T0, 3, true),
            None,
            "not right after start"
        );
        assert_eq!(
            due(up, None, T0, 3, false),
            Some(Due::Nightly),
            "never cleaned, night"
        );
        assert_eq!(
            due(up, None, T0, 14, false),
            Some(Due::Overdue),
            "never cleaned, daytime"
        );
        let last = up - 2 * HOUR_MS;
        assert_eq!(due(up, Some(last), T0, 3, false), None, "cleaned 2 h ago");
        assert_eq!(due(up, Some(last), T0, 14, true), Some(Due::LowStorage));
        assert_eq!(
            due(up, Some(up - 30 * 60_000), T0, 14, true),
            None,
            "low storage: at most hourly"
        );
        assert_eq!(
            due(up, Some(up - 25 * HOUR_MS), T0, 14, false),
            None,
            "a day old: wait for the night"
        );
        assert_eq!(
            due(up, Some(up - 25 * HOUR_MS), T0, 4, false),
            Some(Due::Nightly)
        );
        assert_eq!(
            due(up, Some(up - 37 * HOUR_MS), T0, 14, false),
            Some(Due::Overdue)
        );
    }

    #[test]
    fn compaction_needs_room() {
        let mb = 1u64 << 20;
        assert!(!can_compact(None, 100 * mb));
        assert!(!can_compact(Some(250 * mb), 100 * mb));
        assert!(can_compact(Some(400 * mb), 100 * mb));
        assert!((0..24).contains(&local_hour()));
    }
}
