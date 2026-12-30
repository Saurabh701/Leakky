//! Leakky CLI. See docs/ARCHITECTURE.md.

#![forbid(unsafe_code)]

mod cleanup;
mod config;
mod dashboard;
mod decoys;
mod doctor;
mod export;
mod health;
mod hostnames;
mod notify;
mod pipeline;
mod replay;
mod run;
mod runstate;
mod ui;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use lk_schema::Severity;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "leakky",
    version,
    about = "Local-only monitor for what dev tools do on your Mac"
)]
struct Cli {
    /// Rules directory (default: ./rules, then the installed dir, then built-in rules)
    #[arg(long, global = true, value_name = "DIR")]
    rules: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the monitor (needs root + Full Disk Access)
    Run {
        #[arg(long, default_value = lk_store::DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Also subscribe to ES `write` events (very noisy)
        #[arg(long)]
        include_write: bool,
        /// Also subscribe to ES `get_task_read` (feeds LK-PROC-003; costly:
        /// sysmond emits ~100/s while anything polls process info)
        #[arg(long)]
        include_task_read: bool,
        /// Save the first 30 s of raw eslogger output to eslogger-sample.ndjson
        /// in the data directory (root-only: it holds unredacted paths and commands)
        #[arg(long)]
        sample_raw: bool,
        /// Development only: run even if the binary, rules or data directory
        /// can be changed by a non-root user (which would let it gain root)
        #[arg(long)]
        allow_unsafe_paths: bool,
        /// Watch every user on this Mac, not just whoever is logged in at the
        /// screen (only with their knowledge: it records their activity too)
        #[arg(long)]
        all_users: bool,
        /// Desktop notifications for new alerts at this level or above
        #[arg(long, value_enum, default_value_t = NotifyLevel::Critical)]
        notify: NotifyLevel,
        /// Dashboard port on 127.0.0.1
        #[arg(long, default_value_t = ui::DEFAULT_PORT)]
        ui_port: u16,
        /// Don't start the dashboard
        #[arg(long)]
        no_ui: bool,
        /// Don't open the dashboard in the browser on start
        #[arg(long)]
        no_open: bool,
    },
    /// Open the local dashboard (needs sudo: one-time sign-in link from the running daemon)
    Ui {
        #[arg(long, default_value = lk_store::DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Port for --serve (the daemon's own dashboard reports its port)
        #[arg(long, default_value_t = ui::DEFAULT_PORT)]
        port: u16,
        /// Serve this DB read-only without the daemon (e.g. `replay --db` output)
        #[arg(long)]
        serve: bool,
        /// Print the link instead of opening the browser
        #[arg(long)]
        no_open: bool,
    },
    /// Internal: the dashboard process `leakky run` starts as `_leakky`
    #[command(hide = true)]
    Dashboard {
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        gid: Option<u32>,
    },
    /// Check whether this machine can run Leakky
    Doctor,
    /// Run the engine offline over a recorded NDJSON file
    Replay {
        file: PathBuf,
        /// Persist into this SQLite file instead of an in-memory DB
        #[arg(long)]
        db: Option<PathBuf>,
        /// Emit findings as NDJSON on stdout (summary goes to stderr)
        #[arg(long)]
        json: bool,
        /// Hide findings below this severity
        #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
        min_severity: MinSeverity,
        /// Treat these paths as decoys (a text file with one path a line)
        #[arg(long, value_name = "FILE")]
        decoys: Option<PathBuf>,
    },
    /// Write a scrubbed trace for a bug report to stdout (replay can run it)
    ///
    /// Give a recorded file (e.g. the `--sample-raw` capture) or --alert ID
    /// for a dashboard alert's evidence. Redirect it to a file and read it
    /// before sharing: `sudo leakky export --alert 12 > trace.ndjson`
    Export {
        /// A file `replay` accepts: Leakky events or raw eslogger lines
        #[arg(required_unless_present = "alert", conflicts_with = "alert")]
        file: Option<PathBuf>,
        /// Export the stored evidence of this alert (the number in the
        /// dashboard's alert link; the database is root-only, so use sudo)
        #[arg(long, value_name = "ID")]
        alert: Option<i64>,
        #[arg(long, default_value = lk_store::DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Keep file and folder names in home folders as recorded
        #[arg(long)]
        keep_paths: bool,
        /// Keep website names and IP addresses as recorded
        #[arg(long)]
        keep_network: bool,
    },
    /// Plant fake secrets that alert you when a program opens one (needs sudo)
    Decoys {
        #[arg(long, hide = true, default_value = lk_store::DEFAULT_DB_PATH)]
        db: PathBuf,
        #[command(subcommand)]
        cmd: DecoysCmd,
    },
    /// Rule maintenance
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
}

#[derive(Subcommand)]
enum DecoysCmd {
    /// Create a fake secret in your home folder and watch it
    Add {
        #[arg(value_enum, default_value_t = decoys::Kind::SshKey)]
        kind: decoys::Kind,
        /// Where, such as Documents or "Documents/My taxes" (default: Leakky picks)
        #[arg(long)]
        folder: Option<String>,
        /// Ask for a file name instead of making one up
        #[arg(long)]
        choose_name: bool,
    },
    /// Show your decoys
    List,
    /// Delete decoys, unless they were changed since
    Remove {
        /// Their numbers in `leakky decoys list`
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        numbers: Vec<usize>,
        #[arg(long)]
        all: bool,
    },
    /// Internal: creates or deletes one file as the user, not as root
    #[command(hide = true)]
    Helper {
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        gid: Option<u32>,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Validate rule files and run every rule's inline tests
    Check,
}

/// Which new alerts raise a desktop notification.
#[derive(Clone, Copy, ValueEnum)]
enum NotifyLevel {
    /// "Act now" only (default)
    Critical,
    /// "Check soon" and "Act now"
    High,
    /// No desktop notifications
    Off,
}

impl From<NotifyLevel> for Option<Severity> {
    fn from(n: NotifyLevel) -> Self {
        match n {
            NotifyLevel::Critical => Some(Severity::Critical),
            NotifyLevel::High => Some(Severity::High),
            NotifyLevel::Off => None,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<MinSeverity> for Severity {
    fn from(m: MinSeverity) -> Self {
        match m {
            MinSeverity::Info => Severity::Info,
            MinSeverity::Low => Severity::Low,
            MinSeverity::Medium => Severity::Medium,
            MinSeverity::High => Severity::High,
            MinSeverity::Critical => Severity::Critical,
        }
    }
}

fn rules_check(cli_rules: Option<&std::path::Path>) -> Result<bool> {
    let cfg = config::load(cli_rules)?;
    let resolver = cfg.resolver()?;
    let results = cfg.rules.run_tests(&resolver);
    println!("rules: {} ({} rules)", cfg.origin, cfg.rules.len());
    let untested: Vec<&str> = cfg
        .rules
        .rules()
        .iter()
        .filter(|r| r.def.tests.is_empty())
        .map(|r| r.def.id.as_str())
        .collect();
    let mut failed = 0;
    for r in &results {
        if !r.passed {
            failed += 1;
            println!(
                "  FAIL {} — {}: {}",
                r.rule_id,
                r.name,
                r.message.as_deref().unwrap_or("")
            );
        }
    }
    // The rules Leakky ships leave their tests out; a checkout has them.
    let real = |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_owned());
    let shipped = results.is_empty()
        && cfg
            .dir
            .as_deref()
            .is_none_or(|d| real(d) == real(std::path::Path::new(config::INSTALLED_RULES_DIR)));
    if !shipped && !untested.is_empty() {
        println!("  note: no tests for {}", untested.join(", "));
    }
    let coverage = if shipped {
        println!("  Leakky's own tests are in its source code: run this there to use them");
        vec![]
    } else {
        cfg.rules.coverage_problems()
    };
    for c in &coverage {
        println!("  POLICY {c}");
    }
    println!(
        "{} tests: {} passed, {failed} failed{}",
        results.len(),
        results.len() - failed,
        if coverage.is_empty() {
            String::new()
        } else {
            format!(", {} coverage problems", coverage.len())
        }
    );
    Ok(failed == 0 && coverage.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        // If stderr goes away (e.g. the `tee` in ./start.sh is stopped by
        // Ctrl-C), a failed log write must not be reported with eprintln!:
        // that panics on the same broken pipe and takes the daemon down.
        .log_internal_errors(false)
        .init();
    let cli = Cli::parse();
    let rules = cli.rules.as_deref();
    let res: Result<bool> = match cli.cmd {
        Cmd::Ui {
            db,
            port,
            serve,
            no_open,
        } => {
            if serve {
                match config::load(rules) {
                    Ok(cfg) => ui::serve_viewer(&db, port, !no_open, ui::explanations(&cfg.rules))
                        .await
                        .map(|()| true),
                    Err(e) => Err(e),
                }
            } else {
                ui::launch(&db, !no_open).map(|()| true)
            }
        }
        Cmd::Dashboard { uid, gid } => dashboard::run_child(uid.zip(gid)).await.map(|()| true),
        Cmd::Doctor => doctor::run(config::load(rules)),
        Cmd::Rules {
            cmd: RulesCmd::Check,
        } => rules_check(rules),
        // A decoy nobody watches would only give false comfort.
        Cmd::Decoys { cmd, .. }
            if !lk_sensors::platform::CAN_MONITOR && !matches!(cmd, DecoysCmd::Helper { .. }) =>
        {
            Err(anyhow::anyhow!(
                "decoys need the monitor, which doesn't work on Linux yet"
            ))
        }
        Cmd::Decoys { db, cmd } => match cmd {
            DecoysCmd::Helper { uid, gid } => {
                return ExitCode::from(decoys::run_helper(uid.zip(gid)))
            }
            DecoysCmd::Add {
                kind,
                folder,
                choose_name,
            } => decoys::run(
                &db,
                decoys::Request::Add {
                    kind,
                    folder,
                    choose_name,
                },
            ),
            DecoysCmd::List => decoys::run(&db, decoys::Request::List),
            DecoysCmd::Remove { numbers, all } => {
                decoys::run(&db, decoys::Request::Remove { numbers, all })
            }
        },
        Cmd::Export {
            file,
            alert,
            db,
            keep_paths,
            keep_network,
        } => export::run(export::Options {
            input: match (&file, alert) {
                (_, Some(id)) => export::Input::Alert { db: &db, id },
                (Some(f), None) => export::Input::File(f),
                (None, None) => unreachable!("clap requires FILE or --alert"),
            },
            data_dir: db.parent().unwrap_or(std::path::Path::new("/")),
            keep_paths,
            keep_network,
        }),
        Cmd::Replay {
            file,
            db,
            json,
            min_severity,
            decoys,
        } => config::load(rules).and_then(|cfg| {
            replay::run(
                cfg,
                replay::Options {
                    file: &file,
                    db: db.as_deref(),
                    json,
                    min_severity: min_severity.into(),
                    decoys: decoys.as_deref(),
                },
            )
            .map(|()| true)
        }),
        Cmd::Run {
            db,
            include_write,
            include_task_read,
            sample_raw,
            allow_unsafe_paths,
            all_users,
            notify,
            ui_port,
            no_ui,
            no_open,
        } => match config::load(rules) {
            Ok(cfg) => run::run(
                cfg,
                run::Options {
                    db: &db,
                    include_write,
                    include_task_read,
                    sample_raw,
                    allow_unsafe_paths,
                    all_users,
                    notify: notify.into(),
                    ui_port: (!no_ui).then_some(ui_port),
                    open_browser: !no_open,
                },
            )
            .await
            .map(|()| true),
            Err(e) => Err(e),
        },
    };
    match res {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
