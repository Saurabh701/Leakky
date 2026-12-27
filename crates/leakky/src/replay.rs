//! `leakky replay <file>`: run the full engine offline over a recorded
//! NDJSON file. Accepts `lk_schema::Event` lines and raw eslogger JSON lines
//! (mixed is fine); `#` lines are comments. Deterministic: the clock is the
//! events' own timestamps. ARCHITECTURE §11.

use crate::config::Loaded;
use crate::pipeline::{short, Pipeline};
use anyhow::{bail, Context, Result};
use lk_engine::{Engine, EngineConfig};
use lk_schema::{Event, Severity};
use lk_store::redact::redact_str;
use lk_store::{severity_str, Store};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

pub struct Options<'a> {
    pub file: &'a Path,
    pub db: Option<&'a Path>,
    pub json: bool,
    pub min_severity: Severity,
    /// Treat the paths in this file (one a line) as decoys.
    pub decoys: Option<&'a Path>,
}

pub(crate) enum Line {
    Event(Box<Event>),
    /// An eslogger record of a type the normalizer doesn't map yet.
    Unsupported,
}

pub(crate) fn parse_line(line: &str) -> Result<Line> {
    let v: Value = serde_json::from_str(line).context("not JSON")?;
    if v.get("kind").is_some() {
        Ok(Line::Event(Box::new(
            serde_json::from_value(v).context("not a valid lk_schema Event")?,
        )))
    } else if v.get("event").is_some() && v.get("process").is_some() {
        Ok(lk_sensors::eslogger::normalize(&v)
            .map_or(Line::Unsupported, |e| Line::Event(Box::new(e))))
    } else {
        bail!("neither an lk_schema Event nor an eslogger record")
    }
}

pub fn run(cfg: Loaded, o: Options) -> Result<()> {
    let f = std::fs::File::open(o.file).with_context(|| format!("opening {}", o.file.display()))?;
    let store = match o.db {
        Some(p) => Store::open(p)?,
        None => Store::open_in_memory()?,
    };
    let resolver = cfg.resolver()?;
    let (origin, n_rules) = (cfg.origin.clone(), cfg.rules.len());
    let mut pl = Pipeline::new(
        Engine::new(EngineConfig::default(), cfg.rules, resolver),
        store,
    );
    if let Some(p) = o.decoys {
        let list =
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        let paths = list
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        pl.engine.set_decoys(paths, None);
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if !o.json {
        writeln!(
            out,
            "Leakky replay: {}  (rules: {}, {} loaded)\n",
            o.file.display(),
            origin,
            n_rules
        )?;
    }

    let (mut bad, mut unsupported, mut hidden) = (0u64, 0u64, 0u64);
    let (mut t0, mut last_ts) = (None, 0i64);
    for (n, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ev = match parse_line(line) {
            Ok(Line::Event(e)) => *e,
            Ok(Line::Unsupported) => {
                unsupported += 1;
                continue;
            }
            Err(e) => {
                bad += 1;
                eprintln!("{}:{}: skipped: {e:#}", o.file.display(), n + 1);
                continue;
            }
        };
        let t0 = *t0.get_or_insert(ev.ts);
        last_ts = last_ts.max(ev.ts);
        let h = pl.handle(ev)?;
        let chain: Vec<String> = h
            .attribution
            .iter()
            .flat_map(|a| a.chain.iter().map(short))
            .collect();
        for (f, rec) in &h.findings {
            if f.severity < o.min_severity {
                hidden += 1;
                continue;
            }
            if o.json {
                // Same redaction as storage: detail text and every step's argv.
                let mut red = f.clone();
                red.steps
                    .iter_mut()
                    .for_each(lk_store::redact::redact_event);
                let mut v = serde_json::to_value(&red)?;
                v["detail"] = Value::String(redact_str(&f.detail).into_owned());
                v["actor_key"] = Value::String(f.actor.key());
                v["chain"] = serde_json::to_value(&chain)?;
                v["alert_id"] = serde_json::to_value(rec.alert_id)?;
                writeln!(out, "{v}")?;
            } else {
                writeln!(
                    out,
                    "{:>9}  {:<8}  {:<12} {}\n{:11}actor  {}  (confidence {})\n{:11}chain  {}\n{:11}{}\n",
                    format!("+{:.3}s", (f.ts - t0) as f64 / 1000.0),
                    severity_str(f.severity).to_uppercase(),
                    f.rule_id,
                    f.title,
                    "",
                    f.actor.key(),
                    lk_store::confidence_str(f.confidence),
                    "",
                    if chain.is_empty() { "-".into() } else { chain.join(" ← ") },
                    "",
                    redact_str(&f.detail),
                )?;
            }
        }
    }

    let s = &pl.stats;
    let mut summary = String::new();
    use std::fmt::Write as _;
    writeln!(summary, "Summary")?;
    writeln!(
        summary,
        "  events    {} read · {} kept · {} dropped by pre-filter · {unsupported} unsupported eslogger · {bad} unparseable",
        s.events, s.kept, s.dropped
    )?;
    let by: Vec<String> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .iter()
    .map(|sv| {
        format!(
            "{} {}",
            severity_str(*sv),
            s.findings.get(sv).copied().unwrap_or(0)
        )
    })
    .collect();
    writeln!(summary, "  findings  {}", by.join(" · "))?;
    if hidden > 0 {
        writeln!(
            summary,
            "            ({hidden} below --min-severity {} not shown)",
            severity_str(o.min_severity)
        )?;
    }
    writeln!(
        summary,
        "  alerts    {} active",
        pl.store.active_alerts()?.len()
    )?;
    let top = pl.engine.scores.top(last_ts, 5);
    if !top.is_empty() {
        let t: Vec<String> = top.iter().map(|(k, r)| format!("{k} {r:.0}")).collect();
        writeln!(summary, "  top risk  {}", t.join(" · "))?;
    }
    if let Some(p) = o.db {
        writeln!(summary, "  stored    {}", p.display())?;
    }
    if o.json {
        eprint!("{summary}");
    } else {
        write!(out, "{summary}")?;
    }
    Ok(())
}
