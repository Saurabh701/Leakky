//! Desktop notifications for serious new alerts (ARCHITECTURE §8: osascript
//! as the console user; v2 will use UNUserNotificationCenter).
//!
//! - The daemon is root, and a root process can't post to the user's
//!   Notification Centre, so `osascript` runs as the person at the screen
//!   (`launchctl asuser` + `sudo -u`).
//! - Alert text contains attacker-influenced names (programs, extensions).
//!   It is passed to AppleScript as *arguments* (`on run argv`), never
//!   spliced into the script, so it can't inject AppleScript.
//! - No file paths or other details: notifications can show on the lock
//!   screen. Title + program name only; the dashboard has the rest.
//! - Only a *new* alert notifies (not every repeat of it), never a muted one,
//!   at most [`MAX_PER_WINDOW`] per [`WINDOW_MS`]; the rest are summed up in
//!   one "N more" notification. With nobody at the screen they wait, and a
//!   summary is shown when someone logs in.

use lk_schema::{Actor, Finding, Severity, TsMs};
use lk_store::Recorded;
use serde_json::Value;
use std::collections::VecDeque;

pub const MAX_PER_WINDOW: usize = 3;
pub const WINDOW_MS: i64 = 10 * 60_000;

/// One notification, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub subtitle: String,
    pub body: String,
}

pub struct Notifier {
    /// Lowest severity that notifies; None = off.
    min: Option<Severity>,
    sent: VecDeque<TsMs>,
    /// Serious new alerts not shown yet (rate limit, or nobody at the screen).
    held: u32,
    held_worst: Severity,
}

/// The program, in words people recognise (short version of the
/// dashboard's naming).
pub fn program_name(a: &Actor) -> String {
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
    match a {
        Actor::AiAgent { name } => match name.as_str() {
            "claude-code" => "Claude Code".into(),
            "codex" => "Codex".into(),
            "gemini-cli" => "Gemini CLI".into(),
            other => other.into(),
        },
        Actor::IdeExtension { extension_id, .. } => format!("the {extension_id} add-on"),
        Actor::ExtensionHost { ide, .. } => format!("an add-on in {ide}"),
        Actor::McpServer { name, .. } => format!("the {name} AI tool plug-in"),
        Actor::App { bundle_id, .. } => {
            let b = base(bundle_id);
            let b = b.trim_end_matches(".app");
            b.rsplit('.').next().unwrap_or(b).to_owned()
        }
        Actor::Binary { exe, .. } => base(exe),
    }
}

fn level_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Act now",
        Severity::High => "Check soon",
        Severity::Medium => "Review",
        Severity::Low => "FYI",
        Severity::Info => "Learning",
    }
}

/// Printable, single-line, bounded: names come from programs on the Mac.
fn clean(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > max {
        format!("{}…", t.chars().take(max - 1).collect::<String>())
    } else {
        t
    }
}

impl Notifier {
    pub fn new(min: Option<Severity>) -> Self {
        Self {
            min,
            sent: VecDeque::new(),
            held: 0,
            held_worst: Severity::Info,
        }
    }

    fn room(&mut self, now: TsMs) -> bool {
        // An entry "from the future" means the clock went back (NTP, manual
        // change): treat it as expired rather than staying rate-limited.
        while self
            .sent
            .front()
            .is_some_and(|t| now - t >= WINDOW_MS || now < *t)
        {
            self.sent.pop_front();
        }
        self.sent.len() < MAX_PER_WINDOW
    }

    /// A finding was just recorded. Returns the notification to show now, if
    /// any; `at_screen` is whether someone is logged in to see it.
    pub fn on_finding(
        &mut self,
        f: &Finding,
        rec: &Recorded,
        explain: &Value,
        now: TsMs,
        at_screen: bool,
    ) -> Option<Note> {
        let min = self.min?;
        if f.severity < min {
            tracing::debug!(rule = %f.rule_id, severity = ?f.severity, "no desktop notification: below the --notify level");
            return None;
        }
        let skip = if rec.muted {
            Some("the alert is muted")
        } else if !rec.new_alert {
            Some("it repeats an alert that is still open (dismiss it to be notified again)")
        } else {
            None
        };
        if let Some(why) = skip {
            tracing::info!(rule = %f.rule_id, actor = %f.actor.key(), "no desktop notification: {why}");
            return None;
        }
        if !at_screen || !self.room(now) {
            self.held += 1;
            self.held_worst = self.held_worst.max(f.severity);
            tracing::info!(
                rule = %f.rule_id,
                held = self.held,
                "desktop notification held ({})",
                if at_screen { "more than 3 in 10 minutes" } else { "nobody at the screen" }
            );
            return None;
        }
        self.sent.push_back(now);
        let title = explain[&f.rule_id]["title"].as_str().unwrap_or(&f.title);
        Some(Note {
            title: format!("Leakky · {}", level_word(f.severity)),
            subtitle: clean(title, 90),
            body: clean(
                &format!(
                    "By {}. Open the Leakky dashboard to see what happened and what to do.",
                    program_name(&f.actor)
                ),
                180,
            ),
        })
    }

    /// Call periodically: shows one summary of held alerts once there's
    /// room and someone at the screen.
    pub fn flush(&mut self, now: TsMs, at_screen: bool) -> Option<Note> {
        if self.held == 0 || !at_screen || !self.room(now) {
            return None;
        }
        let n = std::mem::take(&mut self.held);
        let worst = std::mem::replace(&mut self.held_worst, Severity::Info);
        self.sent.push_back(now);
        Some(Note {
            title: format!("Leakky · {}", level_word(worst)),
            subtitle: if n == 1 {
                "1 more serious alert needs a look".into()
            } else {
                format!("{n} more serious alerts need a look")
            },
            body: "Open the Leakky dashboard to see them.".into(),
        })
    }
}

/// The AppleScript: all text arrives as arguments, never as script source.
const SCRIPT: [&str; 3] = [
    "on run argv",
    "display notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv) sound name \"Basso\"",
    "end run",
];

/// The command that shows `n` for the user `uid` (runs as that user).
pub fn command(n: &Note, uid: u32) -> std::process::Command {
    let mut c = std::process::Command::new("/bin/launchctl");
    c.args(["asuser", &uid.to_string(), "/usr/bin/sudo", "-u"])
        .arg(format!("#{uid}"))
        .arg("/usr/bin/osascript");
    for line in SCRIPT {
        c.args(["-e", line]);
    }
    c.arg("--")
        .arg(&n.title)
        .arg(&n.subtitle)
        .arg(&n.body)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    c
}

/// Show it without blocking the daemon (a hung osascript only costs a thread).
pub fn send(n: Note, uid: u32) {
    std::thread::spawn(move || match command(&n, uid).status() {
        Ok(s) if s.success() => {
            tracing::info!(subtitle = %n.subtitle, "desktop notification shown")
        }
        Ok(s) => tracing::warn!(status = %s, "desktop notification failed"),
        Err(e) => tracing::warn!(error = %e, "desktop notification failed"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use lk_schema::Confidence;
    use serde_json::json;

    fn f(sev: Severity) -> Finding {
        Finding {
            rule_id: "LK-SEQ-001".into(),
            title: "Sensitive read followed by upload to new endpoint".into(),
            severity: sev,
            ts: 0,
            actor: Actor::AiAgent {
                name: "claude-code".into(),
            },
            confidence: Confidence::High,
            detail: "cat read /Users/dev/.ssh/id_rsa → 2 KB to evil.example".into(),
            tags: vec![],
            event_ids: vec![],
            steps: vec![],
        }
    }
    fn rec(new_alert: bool, muted: bool) -> Recorded {
        Recorded {
            finding_id: 1,
            alert_id: Some(1),
            new_alert,
            muted,
        }
    }
    fn explain() -> Value {
        json!({"LK-SEQ-001": {"title": "A secret was read, then sent somewhere new on the internet"}})
    }

    #[test]
    fn only_new_unmuted_alerts_at_or_above_the_level() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let note = n
            .on_finding(&f(Severity::Critical), &rec(true, false), &e, 0, true)
            .unwrap();
        assert_eq!(note.title, "Leakky · Act now");
        assert_eq!(
            note.subtitle,
            "A secret was read, then sent somewhere new on the internet"
        );
        assert!(note.body.starts_with("By Claude Code."));
        assert!(
            !note.body.contains("/Users") && !note.subtitle.contains("id_rsa"),
            "no paths on screen"
        );
        assert!(
            n.on_finding(&f(Severity::Critical), &rec(false, false), &e, 1, true)
                .is_none(),
            "repeat of the same alert"
        );
        assert!(
            n.on_finding(&f(Severity::Critical), &rec(true, true), &e, 2, true)
                .is_none(),
            "muted"
        );
        assert!(
            n.on_finding(&f(Severity::High), &rec(true, false), &e, 3, true)
                .is_none(),
            "below the level"
        );
        assert!(
            Notifier::new(None)
                .on_finding(&f(Severity::Critical), &rec(true, false), &e, 4, true)
                .is_none(),
            "off"
        );
        assert!(Notifier::new(Some(Severity::High))
            .on_finding(&f(Severity::High), &rec(true, false), &e, 5, true)
            .is_some());
    }

    #[test]
    fn rate_limited_with_a_summary() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let shown = (0..6)
            .filter(|i| {
                n.on_finding(&f(Severity::Critical), &rec(true, false), &e, *i, true)
                    .is_some()
            })
            .count();
        assert_eq!(shown, MAX_PER_WINDOW);
        assert!(n.flush(60_000, true).is_none(), "still no room");
        let s = n.flush(WINDOW_MS + 1, true).unwrap();
        assert_eq!(s.subtitle, "3 more serious alerts need a look");
        assert!(n.flush(WINDOW_MS + 2, true).is_none(), "summary shown once");
    }

    #[test]
    fn a_backwards_clock_does_not_freeze_the_limit() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let t0 = 10 * WINDOW_MS;
        for i in 0..3 {
            assert!(n
                .on_finding(&f(Severity::Critical), &rec(true, false), &e, t0 + i, true)
                .is_some());
        }
        // the clock jumps back an hour: still allowed to notify
        assert!(n
            .on_finding(
                &f(Severity::Critical),
                &rec(true, false),
                &e,
                t0 - 6 * WINDOW_MS,
                true
            )
            .is_some());
    }

    #[test]
    fn held_while_nobody_is_at_the_screen() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        assert!(n
            .on_finding(&f(Severity::Critical), &rec(true, false), &e, 0, false)
            .is_none());
        assert!(n.flush(1, false).is_none());
        assert_eq!(
            n.flush(2, true).unwrap().subtitle,
            "1 more serious alert needs a look"
        );
    }

    #[test]
    fn hostile_names_stay_arguments() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let mut evil = f(Severity::Critical);
        evil.actor = Actor::Binary {
            exe: "/tmp/x\"; do shell script \"rm -rf ~\" --\n".into(),
            signing_id: None,
        };
        let note = n
            .on_finding(&evil, &rec(true, false), &json!({}), 0, true)
            .unwrap();
        assert!(!note.body.contains('\n'), "control characters removed");
        let c = command(&note, 501);
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        // the script is fixed; the hostile name is only ever a separate argument after "--"
        let dash = args.iter().position(|a| a == "--").unwrap();
        assert!(args[..dash].iter().all(|a| !a.contains("rm -rf")));
        assert!(args[dash + 1..].iter().any(|a| a.contains("rm -rf")));
        assert_eq!(&args[..5], ["asuser", "501", "/usr/bin/sudo", "-u", "#501"]);
    }
}
