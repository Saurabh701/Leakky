//! `leakky doctor`: can this machine run Leakky? ARCHITECTURE §9.
//!
//! Exit status is non-zero only for `Fail` (Leakky can't work here).
//! `Warn` covers things only `run` needs (root, Full Disk Access), so doctor is
//! useful from a normal shell too.

use crate::config::Loaded;
use anyhow::Result;
use lk_sensors::{
    eslogger::EsloggerSensor, inventory::InventorySensor, netpoll::NetPollSensor,
    persistence::PersistenceSensor, Check, CheckStatus, Sensor,
};
use std::process::Command;

fn cmd(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    Some(
        String::from_utf8_lossy(if o.stdout.is_empty() {
            &o.stderr
        } else {
            &o.stdout
        })
        .trim()
        .to_owned(),
    )
}

fn ok(name: &str, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        status: CheckStatus::Ok,
        hint: Some(detail.into()),
    }
}

fn macos_version() -> Check {
    match cmd("/usr/bin/sw_vers", &["-productVersion"]) {
        Some(v) => {
            let major: u32 = v
                .split('.')
                .next()
                .and_then(|m| m.parse().ok())
                .unwrap_or(0);
            let arch = cmd("/usr/bin/uname", &["-m"]).unwrap_or_default();
            if major >= 13 {
                ok("macOS ≥ 13", format!("{v} ({arch})"))
            } else {
                Check::new(
                    "macOS ≥ 13",
                    CheckStatus::Fail,
                    Some(&format!("found {v}; eslogger needs macOS 13+")),
                )
            }
        }
        None => Check::new(
            "macOS ≥ 13",
            CheckStatus::Fail,
            Some("sw_vers not found: not macOS?"),
        ),
    }
}

fn sip() -> Check {
    let s = cmd("/usr/bin/csrutil", &["status"]).unwrap_or_else(|| "unknown".into());
    let detail = if s.contains("enabled") {
        "enabled (good: v1 needs no SIP change)".to_owned()
    } else {
        format!("{s} — Leakky doesn't need SIP off; consider re-enabling it")
    };
    ok("SIP status", detail)
}

/// Said here too, so that a clean report isn't taken for full cover.
fn not_on_linux_yet() -> Check {
    Check::new(
        "network, start-up items",
        CheckStatus::Skip,
        Some("not built for Linux yet: programs and files are watched, uploads aren't"),
    )
}

fn disk_space() -> Check {
    // Where the data directory is, or will be.
    let dir = std::path::Path::new(lk_store::DEFAULT_DB_PATH)
        .ancestors()
        .skip(2)
        .find(|d| d.exists())
        .and_then(|d| d.to_str())
        .unwrap_or("/");
    let avail_kb = cmd("/bin/df", &["-Pk", dir]).and_then(|o| {
        o.lines().nth(1).and_then(|l| {
            l.split_whitespace()
                .nth(3)
                .and_then(|x| x.parse::<u64>().ok())
        })
    });
    match avail_kb {
        Some(kb) if kb >= 2 * 1024 * 1024 => ok(
            "disk space",
            format!(
                "{:.0} GB free (7 days of events ≈ 0.5–2 GB)",
                kb as f64 / 1048576.0
            ),
        ),
        Some(kb) => Check::new(
            "disk space",
            CheckStatus::Warn,
            Some(&format!(
                "{:.1} GB free; 7 days of raw events may need up to 2 GB",
                kb as f64 / 1048576.0
            )),
        ),
        None => Check::new("disk space", CheckStatus::Warn, Some("could not run df")),
    }
}

fn rules(cfg: &Loaded) -> Check {
    let resolver = match cfg.resolver() {
        Ok(r) => r,
        Err(e) => {
            return Check::new(
                "rules",
                CheckStatus::Fail,
                Some(&format!("actors.yaml: {e:#}")),
            )
        }
    };
    let results = cfg.rules.run_tests(&resolver);
    let failed = results.iter().filter(|r| !r.passed).count();
    if failed == 0 {
        ok(
            "rules",
            format!(
                "{} rules, {} tests pass ({})",
                cfg.rules.len(),
                results.len(),
                cfg.origin
            ),
        )
    } else {
        Check::new(
            "rules",
            CheckStatus::Fail,
            Some(&format!(
                "{failed} rule tests fail: run `leakky rules check`"
            )),
        )
    }
}

fn data_dir() -> Check {
    let db = std::path::Path::new(lk_store::DEFAULT_DB_PATH);
    let dir = db.parent().unwrap_or(db);
    // The directory is root-only (0700), so check the directory itself.
    if !dir.exists() {
        return Check::new(
            "data directory",
            CheckStatus::Skip,
            Some(&format!(
                "{} is created by ./start.sh or ./install.sh",
                dir.display()
            )),
        );
    }
    match lk_sensors::secure::check_trusted(dir) {
        Ok(()) => ok("data directory", format!("{} (root-only)", dir.display())),
        Err(e) => Check::new(
            "data directory",
            CheckStatus::Fail,
            Some(&format!("{e}: Leakky (root) won't use it")),
        ),
    }
}

/// The installed program must be root-owned all the way up, or anything
/// running as you could replace what root runs.
fn installed_binary() -> Check {
    let p = std::path::Path::new("/usr/local/libexec/leakky/leakky");
    if !p.exists() {
        return Check::new(
            "installed program",
            CheckStatus::Skip,
            Some(if cfg!(target_os = "macos") {
                "not installed yet: ./start.sh or ./install.sh installs it"
            } else {
                "not installed yet"
            }),
        );
    }
    match lk_sensors::secure::check_trusted(p) {
        Ok(()) => ok("installed program", format!("{} (root-owned)", p.display())),
        Err(e) => Check::new("installed program", CheckStatus::Fail, Some(&e)),
    }
}

fn dashboard_user() -> Check {
    match crate::dashboard::dash_ids() {
        Some((u, _)) => ok(
            "dashboard account",
            format!(
                "{} (uid {u}): the dashboard never runs as root",
                crate::dashboard::DASH_USER
            ),
        ),
        None => Check::new(
            "dashboard account",
            CheckStatus::Skip,
            Some(&format!("not created yet: {}", crate::dashboard::ADD_USER)),
        ),
    }
}

fn launchd() -> Check {
    let p = "/Library/LaunchDaemons/dev.leakky.daemon.plist";
    if std::path::Path::new(p).exists() {
        ok("launchd daemon", format!("installed ({p})"))
    } else {
        Check::new(
            "launchd daemon",
            CheckStatus::Skip,
            Some("not installed: ./install.sh runs Leakky in the background at every boot"),
        )
    }
}

/// Prints the report; returns true if nothing failed.
pub fn run(cfg: Result<Loaded>) -> Result<bool> {
    let mac = cfg!(target_os = "macos");
    let mut sections: Vec<(&str, Vec<Check>)> = vec![];
    if mac {
        sections.push(("system", vec![macos_version(), sip(), disk_space()]));
        let sensors: Vec<Box<dyn Sensor>> = vec![
            Box::new(EsloggerSensor::default()),
            Box::new(NetPollSensor::default()),
            Box::new(PersistenceSensor::default()),
            Box::new(InventorySensor::default()),
            Box::new(lk_sensors::names::NamesSensor),
        ];
        sections.push(("sensors", sensors.iter().flat_map(|s| s.check()).collect()));
    } else {
        sections.push(("system", vec![disk_space()]));
        let mut checks = vec![];
        #[cfg(target_os = "linux")]
        checks.extend(lk_sensors::kernel::KernelSensor.check());
        checks.extend(InventorySensor::default().check());
        checks.push(not_on_linux_yet());
        sections.push(("sensors", checks));
    }
    let rule_check = match &cfg {
        Ok(c) => rules(c),
        Err(e) => Check::new("rules", CheckStatus::Fail, Some(&format!("{e:#}"))),
    };
    let mut config = vec![rule_check];
    config.extend([data_dir(), installed_binary(), dashboard_user()]);
    if mac {
        config.push(launchd());
    }
    sections.push(("config", config));

    println!("Leakky doctor (v{})\n", env!("CARGO_PKG_VERSION"));
    let mut counts = [0usize; 4];
    for (title, checks) in &sections {
        println!("{title}");
        for c in checks {
            let (mark, i) = match c.status {
                CheckStatus::Ok => ("ok  ", 0),
                CheckStatus::Warn => ("warn", 1),
                CheckStatus::Fail => ("FAIL", 2),
                CheckStatus::Skip => ("skip", 3),
            };
            counts[i] += 1;
            match &c.hint {
                Some(h) => println!("  [{mark}] {:<22} {h}", c.name),
                None => println!("  [{mark}] {}", c.name),
            }
        }
        println!();
    }
    let pl = |n: usize, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    println!(
        "{} ok · {} · {} · {} skipped",
        counts[0],
        pl(counts[1], "warning"),
        pl(counts[2], "failure"),
        counts[3]
    );
    if counts[2] == 0 && counts[1] > 0 {
        println!("Warnings only affect `leakky run`; build, replay and rules check work now.");
    }
    Ok(counts[2] == 0)
}
