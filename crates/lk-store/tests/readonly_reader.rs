//! The dashboard runs as an unprivileged user that may only *read* the DB:
//! db, -wal and -shm are root-owned, group-readable (0640). SQLite must let
//! such a reader see the daemon's writes live. Simulated here by making the
//! files read-only (0440) to this user after the writer has opened them.

use lk_schema::{Actor, Confidence, Finding, Severity};
use lk_store::Store;
use std::os::unix::fs::PermissionsExt;

fn finding(ts: i64) -> Finding {
    Finding {
        rule_id: "R".into(),
        title: "t".into(),
        severity: Severity::High,
        ts,
        actor: Actor::AiAgent { name: "a".into() },
        confidence: Confidence::High,
        detail: "d".into(),
        tags: vec![],
        event_ids: vec![],
        steps: vec![],
    }
}

#[test]
fn read_only_reader_sees_live_writes_without_write_access() {
    let dir = std::env::temp_dir().join(format!("lg-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    let mut w = Store::open(&db).unwrap();
    w.record_finding(&finding(1), None).unwrap();
    for f in ["t.db", "t.db-wal", "t.db-shm"] {
        let p = dir.join(f);
        assert!(p.exists(), "{f} exists while the writer is open");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o440)).unwrap();
    }
    let r = Store::open_readonly(&db).expect("reader opens without write access");
    let n = |s: &Store| s.alerts_since(0, 100).unwrap().len();
    assert_eq!(n(&r), 1);
    let mut f2 = finding(2);
    f2.rule_id = "R2".into();
    w.record_finding(&f2, None).unwrap();
    assert_eq!(n(&r), 2, "reader sees the writer's new rows");
    drop(r);
    drop(w);
    for f in ["t.db", "t.db-wal", "t.db-shm"] {
        let _ = std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o600));
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn reopening_keeps_shared_permissions() {
    // Store::open must not reset a group-readable DB to 0600 (that would lock
    // the dashboard out after every restart), but strips group/other write.
    let dir = std::env::temp_dir().join(format!("lg-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    drop(Store::open(&db).unwrap());
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&db), 0o600, "new DB is private");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o666)).unwrap();
    drop(Store::open(&db).unwrap());
    assert_eq!(
        mode(&db),
        0o640,
        "group read kept, write stripped, other removed"
    );
    std::fs::remove_dir_all(dir).ok();
}
