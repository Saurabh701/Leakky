//! Desktop notifications for serious new alerts (ARCHITECTURE §8).
//!
//! - The daemon is root, and a root process can't post to the user's
//!   Notification Centre, so Leakky.app does it as the person at the screen
//!   (`launchctl asuser` + `sudo -u`). A click then opens the alert.
//! - If macOS doesn't let the app notify, nothing pops up: the app warns about
//!   that itself. Only on a Mac without the app does `osascript` show it, which
//!   macOS credits to Script Editor, so a click can't open the alert.
//! - Alert text contains attacker-influenced names (programs, extensions).
//!   It is only ever passed as data, never spliced into a script.
//! - No file paths or other details: notifications can show on the lock
//!   screen. Title + program name only; the dashboard has the rest.
//! - Only a *new* alert notifies (not every repeat of it, but each other decoy
//!   a program opens does), never a muted one,
//!   at most [`MAX_PER_WINDOW`] per [`WINDOW_MS`]; the rest are summed up in
//!   one "N more" notification. With nobody at the screen they wait, and a
//!   summary is shown when someone logs in.
//! - Opened decoys have their own limits ([`MAX_DECOYS_PER_WINDOW`], and
//!   [`MAX_PER_WINDOW`] for one program), so that a program can't cause a few
//!   other alerts first and then open a decoy unnoticed.

use lk_schema::{Actor, Finding, Severity, TsMs};
use lk_store::Recorded;
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const MAX_PER_WINDOW: usize = 3;
/// For all programs together: someone starting many of them can't flood the screen.
pub const MAX_DECOYS_PER_WINDOW: usize = 10;
pub const WINDOW_MS: i64 = 10 * 60_000;

/// One notification, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub subtitle: String,
    pub body: String,
    /// The alert a click opens; None for the list of alerts.
    pub alert_id: Option<i64>,
}

pub struct Notifier {
    /// Lowest severity that notifies; None = off.
    min: Option<Severity>,
    sent: VecDeque<TsMs>,
    /// The same for opened decoys, with the program.
    sent_decoys: VecDeque<(TsMs, String)>,
    /// Serious new alerts not shown yet (rate limit, or nobody at the screen).
    held: u32,
    held_worst: Severity,
    /// (program, decoy) pairs already notified about.
    decoys: HashSet<(String, String)>,
    /// Those of them only counted in `held`: notified about if it happens
    /// again after the summary.
    held_decoys: Vec<(String, String)>,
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

/// An entry "from the future" means the clock went back (NTP, manual change):
/// treat it as expired rather than staying rate-limited.
fn recent(t: TsMs, now: TsMs) -> bool {
    (t..t.saturating_add(WINDOW_MS)).contains(&now)
}

impl Notifier {
    pub fn new(min: Option<Severity>) -> Self {
        Self {
            min,
            sent: VecDeque::new(),
            sent_decoys: VecDeque::new(),
            held: 0,
            held_worst: Severity::Info,
            decoys: HashSet::new(),
            held_decoys: vec![],
        }
    }

    fn room(&mut self, now: TsMs) -> bool {
        self.sent.retain(|t| recent(*t, now));
        self.sent.len() < MAX_PER_WINDOW
    }

    fn room_for_decoy(&mut self, program: &str, now: TsMs) -> bool {
        self.sent_decoys.retain(|(t, _)| recent(*t, now));
        let same = self.sent_decoys.iter().filter(|(_, p)| p == program);
        same.count() < MAX_PER_WINDOW && self.sent_decoys.len() < MAX_DECOYS_PER_WINDOW
    }

    /// A finding was just recorded. Returns the notification to show now, if
    /// any; `at_screen` is whether someone is logged in to see it, and `decoy`
    /// which decoy was opened, if this is about one.
    pub fn on_finding(
        &mut self,
        f: &Finding,
        rec: &Recorded,
        decoy: Option<&str>,
        explain: &Value,
        now: TsMs,
        at_screen: bool,
    ) -> Option<Note> {
        let min = self.min?;
        if f.severity < min {
            tracing::debug!(rule = %f.rule_id, severity = ?f.severity, "no desktop notification: below the --notify level");
            return None;
        }
        // A program going through several decoys is worse than one opening the
        // same one again, and all of it is one alert.
        let another = !rec.muted
            && decoy.is_some_and(|d| {
                if self.decoys.len() >= 10_000 {
                    self.decoys.clear();
                }
                self.decoys.insert((f.actor.key(), d.to_owned()))
            });
        let skip = if rec.muted {
            Some("the alert is muted")
        } else if !rec.new_alert && !another {
            Some("it repeats an alert that is still open (dismiss it to be notified again)")
        } else {
            None
        };
        if let Some(why) = skip {
            tracing::info!(rule = %f.rule_id, actor = %f.actor.key(), "no desktop notification: {why}");
            return None;
        }
        let program = f.actor.key();
        let room = match decoy {
            Some(_) => self.room_for_decoy(&program, now),
            None => self.room(now),
        };
        if !at_screen || !room {
            self.held += 1;
            if let Some(d) = decoy.filter(|_| self.held_decoys.len() < 10_000) {
                self.held_decoys.push((program, d.to_owned()));
            }
            self.held_worst = self.held_worst.max(f.severity);
            tracing::info!(
                rule = %f.rule_id,
                held = self.held,
                "desktop notification held ({})",
                if at_screen { "too many in 10 minutes" } else { "nobody at the screen" }
            );
            return None;
        }
        match decoy {
            Some(_) => self.sent_decoys.push_back((now, program)),
            None => self.sent.push_back(now),
        }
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
            alert_id: rec.alert_id,
        })
    }

    /// Call periodically: shows one summary of held alerts once there's
    /// room and someone at the screen.
    pub fn flush(&mut self, now: TsMs, at_screen: bool) -> Option<Note> {
        if self.held == 0 || !at_screen || !self.room(now) {
            return None;
        }
        let n = std::mem::take(&mut self.held);
        for d in self.held_decoys.drain(..) {
            self.decoys.remove(&d);
        }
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
            alert_id: None,
        })
    }
}

/// Shows a notification from the JSON on its input. The text is never part of
/// the script, so it can't inject code, nor of the arguments: there, "saved
/// passwords" would match LK-EXEC-004 (fake password prompts).
const SCRIPT: &str = r#"ObjC.import("Foundation");
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
const n = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)));
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.displayNotification(n.body, { withTitle: n.title, subtitle: n.subtitle, soundName: "Basso" });"#;

const APP: &str = "/Applications/Leakky.app";

/// Is this the installed Leakky.app, in a version that posts notifications?
/// Admins can put things in /Applications without a password, so a stand-in
/// that swallows alerts is told apart by its owner: ours belongs to root.
fn app_can_post(app: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let ours = [
        "",
        "Contents/Info.plist",
        "Contents/MacOS/Leakky",
        "Contents",
        "Contents/MacOS",
    ]
    .iter()
    .all(|p| {
        std::fs::symlink_metadata(app.join(p))
            .is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0 && !m.is_symlink())
    });
    ours && std::fs::read_to_string(app.join("Contents/Info.plist"))
        .is_ok_and(|s| s.contains("<key>LeakkyPostsNotifications</key>"))
}

/// `program`, run as the user `uid` in their session.
fn as_user(uid: u32, program: &str) -> std::process::Command {
    let mut c = std::process::Command::new("/bin/launchctl");
    c.args(["asuser", &uid.to_string(), "/usr/bin/sudo", "-u"])
        .arg(format!("#{uid}"))
        .arg(program)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    c
}

/// Has Leakky.app show `n`; it writes "posted" to `answer`. Through `open`,
/// not directly: a program we start ourselves would share the monitor's Full
/// Disk Access. `-W`: until it has quit.
fn app_command(n: &Note, uid: u32, answer: &Path) -> std::process::Command {
    let mut c = as_user(uid, "/usr/bin/open");
    c.args(["-g", "-n", "-W", "--stdout"])
        .arg(answer)
        .args([APP, "--args", "--notify"])
        .args([&n.title, &n.subtitle, &n.body])
        .args(n.alert_id.map(|id| id.to_string()));
    c
}

/// Longer than the app gives itself.
const APP_TIMEOUT: Duration = Duration::from_secs(10);

/// Show `n` with Leakky.app, or say why it didn't work.
fn show_with_app(n: &Note, uid: u32) -> anyhow::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Only root can create files here. The user may write to this one, but not
    // swap it for something else, and we read it through our own handle. So the
    // answer is a hint, not proof: the user's own programs could fake it, just
    // as they could dismiss the notification. The alert itself is stored first.
    let answer = PathBuf::from(format!(
        "/var/run/leakky-note-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&answer)?;
    let res = std::os::unix::fs::fchown(&file, Some(uid), None)
        .map_err(Into::into)
        .and_then(|()| ask(app_command(n, uid, &answer), &file, APP_TIMEOUT));
    let _ = std::fs::remove_file(&answer);
    res
}

/// Run `c` and look for "posted" in `file`, which it writes to.
fn ask(
    mut c: std::process::Command,
    mut file: &std::fs::File,
    timeout: Duration,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let mut child = c.spawn()?;
    while child.try_wait()?.is_none() {
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("no answer");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut got = String::new();
    file.seek(SeekFrom::Start(0))?;
    let _ = file.take(20).read_to_string(&mut got);
    match got.trim() {
        "posted" => Ok(()),
        "denied" => anyhow::bail!("notifications are switched off for Leakky in System Settings"),
        "not asked" => anyhow::bail!("nobody has allowed Leakky to notify yet"),
        _ => anyhow::bail!("it failed"),
    }
}

/// Shows a notification without the app; `show_with_script` feeds it.
fn script_command(uid: u32) -> std::process::Command {
    let mut c = as_user(uid, "/usr/bin/osascript");
    c.args(["-l", "JavaScript", "-e", SCRIPT])
        .stdin(std::process::Stdio::piped());
    c
}

fn script_input(n: &Note) -> String {
    serde_json::json!({"title": n.title, "subtitle": n.subtitle, "body": n.body}).to_string()
}

fn show_with_script(mut c: std::process::Command, n: &Note) -> anyhow::Result<()> {
    let mut child = c.spawn()?;
    if let Some(mut input) = child.stdin.take() {
        // If it quit early, its exit status below says more than this would.
        let _ = input.write_all(script_input(n).as_bytes());
    }
    let s = child.wait()?;
    anyhow::ensure!(s.success(), "osascript: {s}");
    Ok(())
}

/// Show it without blocking the daemon (a hung helper only costs a thread).
pub fn send(n: Note, uid: u32) {
    std::thread::spawn(move || {
        if app_can_post(Path::new(APP)) {
            // Not another way if this fails: a click on that would open Script
            // Editor, and someone who said no to notifications meant it.
            match show_with_app(&n, uid) {
                Ok(()) => {
                    tracing::info!(subtitle = %n.subtitle, "desktop notification shown by Leakky.app")
                }
                Err(e) => {
                    tracing::warn!(error = %e, "no desktop notification; the alert is in Leakky")
                }
            }
            return;
        }
        match show_with_script(script_command(uid), &n) {
            Ok(()) => tracing::info!(subtitle = %n.subtitle, "desktop notification shown"),
            Err(e) => tracing::warn!(error = %e, "desktop notification failed"),
        }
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
            .on_finding(&f(Severity::Critical), &rec(true, false), None, &e, 0, true)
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
            n.on_finding(
                &f(Severity::Critical),
                &rec(false, false),
                None,
                &e,
                1,
                true
            )
            .is_none(),
            "repeat of the same alert"
        );
        assert!(
            n.on_finding(&f(Severity::Critical), &rec(true, true), None, &e, 2, true)
                .is_none(),
            "muted"
        );
        assert!(
            n.on_finding(&f(Severity::High), &rec(true, false), None, &e, 3, true)
                .is_none(),
            "below the level"
        );
        assert!(
            Notifier::new(None)
                .on_finding(&f(Severity::Critical), &rec(true, false), None, &e, 4, true)
                .is_none(),
            "off"
        );
        assert!(Notifier::new(Some(Severity::High))
            .on_finding(&f(Severity::High), &rec(true, false), None, &e, 5, true)
            .is_some());
    }

    #[test]
    fn each_decoy_a_program_opens_notifies_once() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let mut opens = |new, muted, decoy| {
            let f = f(Severity::Critical);
            n.on_finding(&f, &rec(new, muted), Some(decoy), &e, 0, true)
                .is_some()
        };
        assert!(opens(true, false, "/a"));
        assert!(!opens(false, false, "/a"), "the same one again");
        assert!(!opens(false, true, "/b"), "muted");
        assert!(opens(false, false, "/b"), "another decoy, same alert");
        assert!(!opens(false, false, "/b"));
    }

    #[test]
    fn other_alerts_cant_hold_back_an_opened_decoy() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let mut shows = |program: &str, decoy: Option<&str>, now| {
            let mut f = f(Severity::Critical);
            f.actor = Actor::AiAgent {
                name: program.into(),
            };
            n.on_finding(&f, &rec(true, false), decoy, &e, now, true)
                .is_some()
        };
        for _ in 0..MAX_PER_WINDOW {
            assert!(shows("noisy", None, 0));
        }
        assert!(!shows("noisy", None, 1), "the usual limit is used up");
        assert!(shows("noisy", Some("/a"), 2), "a decoy still shows");
        assert!(shows("noisy", Some("/b"), 3));
        assert!(shows("noisy", Some("/c"), 4));
        assert!(!shows("noisy", Some("/d"), 5), "one program has a limit");
        assert!(shows("thief", Some("/a"), 6), "and can't use up another's");

        // four so far; many programs can't flood the screen either
        let more = (0..50)
            .filter(|i| shows(&format!("p{i}"), Some("/a"), 7))
            .count();
        assert_eq!(more, MAX_DECOYS_PER_WINDOW - 4);
        assert!(shows("late", Some("/a"), WINDOW_MS + 7), "room again");
        let s = n.flush(WINDOW_MS + 8, true).unwrap();
        assert_eq!(s.subtitle, "46 more serious alerts need a look");
    }

    #[test]
    fn a_held_decoy_notifies_again_after_the_summary() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let (e, f) = (explain(), f(Severity::Critical));
        let open = |n: &mut Notifier, decoy, now| {
            n.on_finding(&f, &rec(false, false), Some(decoy), &e, now, true)
                .is_some()
        };
        for d in ["/a", "/b", "/c"] {
            assert!(open(&mut n, d, 0));
        }
        for i in 1..100 {
            assert!(!open(&mut n, "/d", i), "over the limit");
        }
        let s = n.flush(WINDOW_MS, true).unwrap();
        assert_eq!(s.subtitle, "1 more serious alert needs a look");
        assert!(open(&mut n, "/d", WINDOW_MS + 1), "never shown by itself");
        assert!(!open(&mut n, "/d", WINDOW_MS + 2));
        assert!(!open(&mut n, "/a", WINDOW_MS + 3), "this one was shown");
    }

    #[test]
    fn opened_decoys_leave_the_usual_limit_alone() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let (e, f) = (explain(), f(Severity::Critical));
        for d in ["/a", "/b", "/c"] {
            let shown = n.on_finding(&f, &rec(true, false), Some(d), &e, 0, true);
            assert!(shown.is_some());
        }
        let upload = n.on_finding(&f, &rec(true, false), None, &e, 1, true);
        assert!(upload.is_some(), "what was sent afterwards still shows");
    }

    #[test]
    fn rate_limited_with_a_summary() {
        let mut n = Notifier::new(Some(Severity::Critical));
        let e = explain();
        let shown = (0..6)
            .filter(|i| {
                n.on_finding(
                    &f(Severity::Critical),
                    &rec(true, false),
                    None,
                    &e,
                    *i,
                    true,
                )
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
                .on_finding(
                    &f(Severity::Critical),
                    &rec(true, false),
                    None,
                    &e,
                    t0 + i,
                    true
                )
                .is_some());
        }
        // the clock jumps back an hour: still allowed to notify
        assert!(n
            .on_finding(
                &f(Severity::Critical),
                &rec(true, false),
                None,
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
            .on_finding(
                &f(Severity::Critical),
                &rec(true, false),
                None,
                &e,
                0,
                false
            )
            .is_none());
        assert!(n.flush(1, false).is_none());
        assert_eq!(
            n.flush(2, true).unwrap().subtitle,
            "1 more serious alert needs a look"
        );
    }

    #[test]
    fn only_the_installed_app_is_trusted_to_post() {
        let app = std::env::temp_dir().join(format!("leakky-app-{}", std::process::id()));
        let app = app.as_path();
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(app.join("Contents/MacOS/Leakky"), "").unwrap();
        let plist = include_str!("../../../macos/app/Info.plist");
        assert!(plist.contains("<key>LeakkyPostsNotifications</key><true/>"));
        std::fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        if !lk_sensors::is_root() {
            assert!(!app_can_post(app), "complete, but not owned by root");
        }
        assert!(!app_can_post(Path::new("/Applications/Missing.app")));
        let _ = std::fs::remove_dir_all(app);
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
            .on_finding(&evil, &rec(true, false), None, &json!({}), 0, true)
            .unwrap();
        assert!(!note.body.contains('\n'), "control characters removed");
        let args = |c: std::process::Command| -> Vec<String> {
            c.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        // the app gets it as one argument, with the alert to open
        let app = args(app_command(&note, 501, Path::new("/x")));
        let at = app.iter().position(|a| a == "--notify").unwrap();
        assert_eq!(
            app[at + 1..],
            [&note.title, &note.subtitle, &note.body, "1"]
        );
        assert!(app[..at].iter().all(|a| !a.contains("rm -rf")));
        // osascript gets it as input: its arguments never change
        let script = args(script_command(501));
        assert_eq!(
            &script[..5],
            ["asuser", "501", "/usr/bin/sudo", "-u", "#501"]
        );
        assert!(
            !script.join(" ").to_lowercase().contains("password"),
            "would look like a fake password prompt (LK-EXEC-004)"
        );
        let input: Value = serde_json::from_str(&script_input(&note)).unwrap();
        assert_eq!(input["body"], note.body);
    }

    #[test]
    fn a_script_that_quits_early_is_judged_by_its_exit() {
        let note = Note {
            title: "t".into(),
            subtitle: "s".into(),
            body: "x".repeat(1 << 20), // more than a pipe holds
            alert_id: None,
        };
        for (program, ok) in [("/usr/bin/true", true), ("/usr/bin/false", false)] {
            let mut c = std::process::Command::new(program);
            c.stdin(std::process::Stdio::piped());
            assert_eq!(show_with_script(c, &note).is_ok(), ok, "{program}");
        }
    }

    #[test]
    fn a_notification_counts_only_once_the_app_says_so() {
        let path = std::env::temp_dir().join(format!("leakky-answer-{}", std::process::id()));
        let run = |script: &str, timeout| {
            let _ = std::fs::remove_file(&path);
            let file = std::fs::File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            let mut c = std::process::Command::new("/bin/sh");
            c.args(["-c", script, "sh"]).arg(&path);
            ask(c, &file, timeout)
        };
        let long = Duration::from_secs(10);
        assert!(run("echo posted >> \"$1\"", long).is_ok());
        assert!(run("exit 0", long).is_err(), "opened, but said nothing");
        assert!(run("echo nope > \"$1\"", long).is_err());
        let e = run("echo denied > \"$1\"", long).unwrap_err();
        assert!(e.to_string().contains("switched off"));
        assert!(run("sleep 5", Duration::from_millis(100)).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
