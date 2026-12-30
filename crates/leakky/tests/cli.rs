//! End-to-end CLI tests against the checked-in fixture and rules.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn leakky(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_leakky"))
        .args(args)
        .current_dir(root())
        .env("RUST_LOG", "warn")
        .output()
        .expect("run leakky")
}

#[test]
fn replay_fixture_finds_every_scenario() {
    let out = leakky(&["replay", "fixtures/sample.ndjson", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let findings: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let hits = |rule: &str, actor: &str| {
        findings
            .iter()
            .filter(|f| f["rule_id"] == rule && f["actor_key"] == actor)
            .count()
    };
    let claude = "agent:claude-code";
    let ext = "ext:vscode:evil-pub.helpful-theme";
    for (rule, actor) in [
        ("LK-FILE-006", claude),
        ("LK-FILE-002", claude),
        ("LK-EXEC-001", claude),
        ("LK-SEQ-002", claude),
        ("LK-SEQ-001", claude),
        ("LK-FILE-001", ext),
        ("LK-SEQ-001", ext),
        ("LK-EXEC-003", claude),
        ("LK-SEQ-005", claude),
        ("LK-FILE-003", "mcp:claude-code:fs-helper"),
        ("LK-SEQ-003", claude),
        (
            "LK-SEQ-004",
            "bin:/Users/dev/.local/share/totally-legit/updater",
        ),
        ("LK-EXEC-006", "app:/Applications/Cursor.app"),
    ] {
        assert_eq!(hits(rule, actor), 1, "{rule} for {actor}");
    }
    // Scenario I: the fake-job-interview repo. Every step of the chain is
    // reported, ending in "read a secret, then uploaded it" (Act now).
    let term = "app:com.googlecode.iterm2";
    for rule in [
        "LK-EXEC-007",
        "LK-FILE-003",
        "LK-WALLET-001",
        "LK-WALLET-002",
        "LK-MSG-001",
        "LK-COLLECT-001",
        "LK-SEQ-001",
        "LK-EXEC-009",
        "LK-EXEC-010",
        "LK-EXEC-008",
    ] {
        assert_eq!(hits(rule, term), 1, "scenario I: {rule}");
    }
    for rule in ["LK-PERSIST-001", "LK-PERSIST-003", "LK-TCC-001"] {
        assert_eq!(
            findings.iter().filter(|f| f["rule_id"] == rule).count(),
            1,
            "{rule}"
        );
    }
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["rule_id"] == "LK-INV-001")
            .count(),
        1,
        "only the added MCP server, not the first-scan one"
    );
    // Benign controls stay quiet: ssh reading its key, aws-cli, mds, zsh
    // reading .zshrc, Chrome's update clone opening the keychain, Claude Code
    // reading its own Keychain token (the last two were false positives live).
    // Scenario C and scenario I each add one background launcher.
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["rule_id"] == "LK-PERSIST-002")
            .count(),
        2
    );
    assert_eq!(
        findings.len(),
        29,
        "unexpected extra findings: {findings:#?}"
    );
    // Secrets in argv never reach output.
    assert!(!findings
        .iter()
        .any(|f| f.to_string().contains("FAKEFAKEFAKE")));
    // The extension is pinned with high confidence.
    let f = findings.iter().find(|f| f["actor_key"] == ext).unwrap();
    assert_eq!(f["confidence"], "high");
}

#[test]
fn replay_persists_to_db() {
    let dir = std::env::temp_dir().join(format!("lg-cli-test-{}", std::process::id()));
    let db = dir.join("replay.db");
    let out = leakky(&[
        "replay",
        "fixtures/sample.ndjson",
        "--db",
        db.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("28 active"), "{text}");
    assert!(db.exists());
    // Only flagged activity is written: at most one stored event per finding
    // at FYI level or above (29 of them), not every event the fixture has.
    let store = lk_store::Store::open_readonly(&db).unwrap();
    let events = store.count("events").unwrap();
    assert!(events > 0 && events <= 29, "stored {events} events");
    assert!(store.count("findings").unwrap() >= 29);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rules_check_passes() {
    let out = leakky(&["rules", "check"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains(" 0 failed"), "{text}");
}

#[test]
fn rules_check_reports_a_broken_rule() {
    let dir = std::env::temp_dir().join(format!("lg-rules-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("default.yaml"),
        "- id: X\n  title: t\n  severity: high\n  when: {kind: file_open, path_glob: /a}\n  tests:\n    - expect: match\n      event: {process: {exe: /bin/cat}, kind: {type: file_open, path: /b, access: read}}\n",
    )
    .unwrap();
    let out = leakky(&["--rules", dir.to_str().unwrap(), "rules", "check"]);
    std::fs::remove_dir_all(&dir).ok();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL X"));
}

#[test]
fn doctor_runs_without_root() {
    let out = leakky(&["doctor"]);
    let text = String::from_utf8_lossy(&out.stdout);
    if cfg!(target_os = "macos") {
        assert!(text.contains("eslogger present"), "{text}");
    } else {
        // It must not look ready where nothing can be watched.
        assert!(text.contains("[FAIL] monitoring"), "{text}");
        assert!(!out.status.success());
    }
    assert!(text.contains("rules"), "{text}");
}

#[test]
fn run_refuses_without_root() {
    if Command::new("id")
        .arg("-u")
        .output()
        .map(|o| o.stdout == b"0\n")
        .unwrap_or(false)
    {
        return; // running tests as root: don't start the daemon
    }
    let out = leakky(&["run", "--db", "/nonexistent/x.db"]);
    assert!(!out.status.success());
    let why = if cfg!(target_os = "macos") {
        "needs root"
    } else {
        "can't watch a Linux computer yet"
    };
    assert!(String::from_utf8_lossy(&out.stderr).contains(why));
}

/// `export` must give a trace that replays to the same findings, credited
/// to the same programs, with nothing left that could identify the Mac.
#[test]
fn exported_trace_replays_the_same() {
    let findings = |file: &str| {
        let out = leakky(&["replay", file, "--json"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut v: Vec<(String, String)> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .map(|f| (f["rule_id"].to_string(), f["actor_key"].to_string()))
            .collect();
        v.sort();
        v
    };
    let out = leakky(&["export", "fixtures/sample.ndjson"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let trace = String::from_utf8(out.stdout).unwrap();
    assert!(trace.starts_with("# Leakky export"));
    // Website names and server addresses from the fixture are gone.
    for gone in ["collector.helpful-theme.dev", "203.0.113."] {
        assert!(!trace.contains(gone), "{gone} survived the export");
    }
    let dir = std::env::temp_dir().join(format!("leakky-export-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("trace.ndjson");
    std::fs::write(&file, &trace).unwrap();
    let after = findings(file.to_str().unwrap());
    std::fs::remove_dir_all(&dir).ok();
    assert!(!after.is_empty());
    assert_eq!(findings("fixtures/sample.ndjson"), after);
}

/// One real (scrubbed) eslogger record per event type, recorded on macOS
/// 26.5. Guards the normalizer against format drift.
#[test]
fn real_eslogger_records_all_parse() {
    let out = leakky(&["replay", "fixtures/eslogger/macos26.5-shapes.ndjson"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("8 read") && text.contains("0 unsupported eslogger · 0 unparseable"),
        "{text}"
    );
}

/// Fixtures, rules and docs ship with the code: they must never carry real
/// data from the machine they were recorded on (usernames, hostnames, live
/// tokens). Recorded eslogger output is the usual way this happens.
#[test]
fn shipped_files_hold_no_real_machine_data() {
    let mut needles: Vec<String> = vec![];
    for var in ["USER", "LOGNAME", "SUDO_USER"] {
        if let Ok(u) = std::env::var(var) {
            if u.len() >= 3 && !["dev", "root", "runner"].contains(&u.as_str()) {
                needles.push(format!("/Users/{u}"));
            }
        }
    }
    if let Ok(o) = Command::new("/usr/sbin/scutil")
        .args(["--get", "LocalHostName"])
        .output()
    {
        let h = String::from_utf8_lossy(&o.stdout).trim().to_owned();
        if h.len() >= 3 {
            needles.push(h);
        }
    }
    // Token shapes that redaction catches; fixtures use FAKE placeholders.
    let token = regex_lite_tokens();
    let mut bad = vec![];
    for dir in ["fixtures", "rules", "docs"] {
        let mut stack = vec![root().join(dir)];
        while let Some(p) = stack.pop() {
            if p.is_dir() {
                stack.extend(std::fs::read_dir(&p).unwrap().flatten().map(|e| e.path()));
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            for n in &needles {
                if text.contains(n.as_str()) {
                    bad.push(format!("{}: contains {n:?}", p.display()));
                }
            }
            for line in text.lines() {
                if let Some(t) = token(line) {
                    bad.push(format!("{}: token-shaped {t:?}", p.display()));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "real data in shipped files:\n{}",
        bad.join("\n")
    );
}

/// Live-looking secrets (anything not marked FAKE / EXAMPLE).
fn regex_lite_tokens() -> impl Fn(&str) -> Option<String> {
    let prefixes = ["ghp_", "github_pat_", "sk-ant-", "xoxb-", "glpat-", "AKIA"];
    move |line: &str| {
        for p in prefixes {
            let mut rest = line;
            while let Some(i) = rest.find(p) {
                let tok: String = rest[i..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                let up = tok.to_ascii_uppercase();
                if tok.len() >= p.len() + 16 && !up.contains("FAKE") && !up.contains("EXAMPLE") {
                    return Some(tok);
                }
                rest = &rest[i + p.len()..];
            }
        }
        None
    }
}

/// The privilege-separated dashboard, end to end: start `leakky
/// dashboard` (as this user; the daemon runs it as `_leakky`), play the
/// daemon's side of the pipe, sign in over HTTP and mute an alert. The mute
/// must come back to the daemon as a SetStatus request; the dashboard itself
/// never writes the DB.
#[test]
fn dashboard_child_round_trip() {
    use std::io::{BufRead, BufReader, Read, Write};
    let dir = std::env::temp_dir().join(format!("lg-dashe2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    // a DB with one alert, via replay of the fixture
    let out = leakky(&[
        "replay",
        "fixtures/sample.ndjson",
        "--db",
        db.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_leakky"))
        .arg("dashboard")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .env("RUST_LOG", "warn")
        .spawn()
        .unwrap();
    let mut to = child.stdin.take().unwrap();
    let mut from = BufReader::new(child.stdout.take().unwrap());
    let mut send = |v: serde_json::Value| writeln!(to, "{v}").unwrap();
    send(
        serde_json::json!({"type": "init", "db": db, "token": "t".repeat(64), "port": port,
                            "started_at": 0, "explain": {}}),
    );
    let mut line = String::new();
    from.read_line(&mut line).unwrap();
    assert!(line.contains("\"ready\""), "{line}");
    send(serde_json::json!({"type": "nonce", "nonce": "ab".repeat(16)}));
    std::thread::sleep(std::time::Duration::from_millis(200));

    let http = |method: &str, path: &str, headers: &str, body: &str| -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    };
    let r = http(
        "POST",
        "/api/session",
        "",
        &format!("{{\"nonce\":\"{}\"}}", "ab".repeat(16)),
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let body = r.split("\r\n\r\n").nth(1).unwrap();
    let sid = serde_json::from_str::<serde_json::Value>(body).unwrap()["session"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("X-Leakky-Session: {sid}\r\nX-Leakky: 1\r\n");
    let r = http("GET", "/api/alerts?range=9000000000000", &auth, "");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let alerts: serde_json::Value =
        serde_json::from_str(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let id = alerts[0]["id"].as_i64().unwrap();

    // mute in a thread; meanwhile answer the dashboard's SetStatus as the daemon would
    let auth2 = auth.clone();
    let h = std::thread::spawn(move || {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = r#"{"status":"muted","days":7}"#;
        write!(s, "POST /api/alerts/{id}/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n{auth2}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    });
    let mut req = String::new();
    from.read_line(&mut req).unwrap();
    let v: serde_json::Value = serde_json::from_str(&req).unwrap();
    assert_eq!(
        (v["type"].as_str(), v["status"].as_str(), v["days"].as_u64()),
        (Some("set_status"), Some("muted"), Some(7)),
        "{req}"
    );
    assert_eq!(v["ids"][0].as_i64(), Some(id));
    send(
        serde_json::json!({"type": "status_result", "req": v["req"], "changed": [id], "muted_until": 123, "error": null}),
    );
    let r = h.join().unwrap();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"muted_until\":123"), "{r}");

    // closing the pipe (daemon gone) makes the dashboard exit
    drop(to);
    let st = child.wait().unwrap();
    assert!(st.success() || st.code().is_some());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn replay_reports_an_opened_decoy_once_and_the_upload_after_it() {
    let found = |args: &[&str]| -> Vec<(String, String)> {
        let out = leakky(&[&["replay", "fixtures/decoy.ndjson", "--json"], args].concat());
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|f| f["severity"] == "critical" || f["severity"] == "high")
            .map(|f| (f["rule_id"].to_string(), f["severity"].to_string()))
            .collect()
    };
    let pair = |a: &str, b: &str| (format!("\"{a}\""), format!("\"{b}\""));
    assert_eq!(
        found(&["--decoys", "fixtures/decoys.txt"]),
        [
            pair("LK-DECOY-001", "critical"),
            pair("LK-SEQ-001", "critical")
        ]
    );
    // without the list the same file is nothing special
    assert!(!found(&[]).contains(&pair("LK-DECOY-001", "critical")));
}

#[test]
fn the_decoy_list_needs_sudo() {
    for args in [
        &["decoys", "add"][..],
        &["decoys", "list"],
        &["decoys", "remove", "--all"],
    ] {
        let out = leakky(args);
        assert!(!out.status.success());
        let why = if cfg!(target_os = "macos") {
            "sudo"
        } else {
            "doesn't work on Linux yet"
        };
        assert!(String::from_utf8_lossy(&out.stderr).contains(why));
    }
}

/// The real helper process, as the user running the tests, in a temp folder.
#[test]
fn the_decoy_helper_creates_and_deletes_one_file() {
    use std::io::Write;
    let home = std::env::temp_dir().join(format!("lk-helper-{}", std::process::id()));
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    let file = home.join(".ssh/old-nas.pem");
    let ask = |order: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_leakky"))
            .args(["decoys", "helper"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(order.as_bytes()).unwrap();
        let out = c.wait_with_output().unwrap();
        assert!(out.stdout.is_empty());
        out.status.code()
    };
    let plant = |name: &str| {
        serde_json::json!({"do": "plant", "home": home, "folder": ".ssh", "name": name, "contents": "x"})
            .to_string()
    };
    assert_eq!(ask(&plant("old-nas.pem")), Some(0));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "x");
    assert_eq!(ask(&plant("old-nas.pem")), Some(12), "taken");
    assert_eq!(ask(&plant("../escaped")), Some(1));
    assert!(!home.join("escaped").exists());
    for junk in ["", "{}", "null", "{\"do\":\"plant\"}", "\u{0}\u{0}"] {
        assert_eq!(ask(junk), Some(1), "{junk:?}");
    }
    let remove = |contents: &str| {
        serde_json::json!({"do": "remove", "path": file, "contents": contents}).to_string()
    };
    assert_eq!(ask(&remove("y")), Some(14), "changed");
    assert!(file.exists());
    assert_eq!(ask(&remove("x")), Some(0));
    assert!(!file.exists());
    assert_eq!(ask(&remove("x")), Some(13), "gone");
    std::fs::remove_dir_all(home).ok();
}
