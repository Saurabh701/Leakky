//! `leakky export`: a scrubbed trace for a bug report.
//!
//! Reads a recorded file (anything `replay` accepts, e.g. the root-only
//! `eslogger-sample.ndjson`) or one alert's stored evidence, and writes
//! `lk_schema::Event` NDJSON to stdout that `leakky replay` runs as is.
//!
//! What is scrubbed (see [`Scrubber`]):
//! - token-shaped secrets (the storage redaction, applied to every string);
//! - user names (`/Users/<name>` and the bare name), the account's full name
//!   and this Mac's names. One- and two-letter names too, except where they
//!   are a command's switch (`-c`) or part of an IP address;
//! - email addresses;
//! - file and folder names in home folders and on other volumes, and relative
//!   paths in commands, except dot-folders, `Library`,
//!   the standard folders (Desktop, Downloads…) and what sits inside
//!   `node_modules` or a dot-folder (rules and attribution need those);
//! - website names and IP addresses, mapped consistently so "the same server
//!   twice" stays visible (IPv4 keeps its /24 grouping, which baselines use);
//! - the names of the user's decoys, always, if the list can be read (root);
//! - timestamps, shifted so the trace starts at 2025-01-01 (gaps kept).
//!
//! Output goes to stdout only, so `sudo leakky export … > trace.ndjson`
//! leaves a file the user owns and the root process writes no file at all.
//! A final check looks for anything known-private that survived.

use anyhow::{bail, Context, Result};
use lk_schema::{Event, EventKind, Source};
use lk_store::redact::redact_str;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::LazyLock;

/// Exported traces start here (2025-01-01T00:00:00Z); gaps are kept.
pub const EPOCH_MS: i64 = 1_735_689_600_000;
/// Events held in memory at once (the scrubber needs two passes).
const MAX_EVENTS: usize = 1_000_000;

pub enum Input<'a> {
    File(&'a Path),
    Alert { db: &'a Path, id: i64 },
}

pub struct Options<'a> {
    pub input: Input<'a>,
    /// Leakky's data folder, which has the list of decoys.
    pub data_dir: &'a Path,
    pub keep_paths: bool,
    pub keep_network: bool,
}

/// What this machine knows about its owner, for scrubbing and the final check.
#[derive(Default, Clone)]
pub struct Identity {
    pub users: Vec<String>,
    pub full_names: Vec<String>,
    pub machine_names: Vec<String>,
}

impl Identity {
    /// User and machine names of this Mac. Runs `id` and `scutil` locally.
    pub fn local() -> Self {
        let mut id = Identity::default();
        for var in ["SUDO_USER", "USER", "LOGNAME"] {
            if let Ok(u) = std::env::var(var) {
                if u != "root" && !id.users.contains(&u) {
                    id.users.push(u);
                }
            }
        }
        let out = |cmd: &str, args: &[&str]| {
            std::process::Command::new(cmd)
                .args(args)
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        for u in id.users.clone() {
            if let Some(n) = out("/usr/bin/id", &["-F", &u]) {
                id.full_names.push(n);
            }
        }
        for key in ["ComputerName", "LocalHostName", "HostName"] {
            if let Some(n) = out("/usr/sbin/scutil", &["--get", key]) {
                id.machine_names.push(n);
            }
        }
        if let Some(n) = out("/bin/hostname", &[]) {
            id.machine_names
                .push(n.trim_end_matches(".local").to_owned());
            id.machine_names.push(n);
        }
        id.machine_names.sort();
        id.machine_names.dedup();
        id
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Stats {
    pub events: usize,
    pub users: usize,
    pub names: usize,
    pub emails: usize,
    pub hosts: usize,
    pub addresses: usize,
    pub path_parts: usize,
    pub tokens: usize,
}

static USERS_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"/Users/([^/\s"':;,=]+)"#).unwrap());
/// A home or volume path inside a longer string: quoted (names can have
/// spaces), or up to the next space that isn't escaped with a backslash.
static PATH_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        (?:') (?P<p1>(?:/Users/|/Volumes/|~/)[^']*) '
      | (?:") (?P<p2>(?:/Users/|/Volumes/|~/)[^"]*) "
      | (?:^|[^\w./~-]|file://(?:localhost)?|(?:^|\s)-[A-Za-z])
        (?P<p3>(?:/Users/|/Volumes/|~/)(?:\\.|[^\s"':;,=|&<>()\\])*)
      # Home folders after anything else: /System/Volumes/Data/Users/…
      | (?P<p4>/Users/(?:\\.|[^\s"':;,=|&<>()\\])*)"#,
    )
    .unwrap()
});
/// `--file=/Users/me/My Work/x`, `-I/Users/…` or `/System/Volumes/Data/Users/…`
/// as one argument: the path runs to the end.
static OPTION_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(-[\w-]+=|-[A-Za-z]|/System/Volumes/Data)((?:/Users/|/Volumes/|~/).*)$").unwrap()
});
/// `clients/acme/plan.txt` in a command. Not `@scope/package` (which AI tool
/// plug-in ran matters) and not `https://…`.
static RELATIVE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(^|[\s"'=:;,(|&<>])((?:[\w.]|\\.)(?:[\w.@%+-]|\\.)*(?:/(?:[\w.@%+-]|\\.)+)+/?)"#)
        .unwrap()
});
static MIME_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:application|audio|font|image|multipart|text|video)/[\w.+-]+$").unwrap()
});
static IPV6_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|[^\w:.])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})($|[^\w:.])").unwrap()
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}").unwrap()
});
static URL_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"://(?:[^/@\s]*@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})").unwrap()
});
/// A one-word server name (`http://intranet/…`), only after network schemes.
static URL_SHORT_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:https?|wss?|ssh|s?ftps?|git|smb|afp|postgres(?:ql)?|mysql|redis|mongodb)://(?:[^/@\s]*@)?([a-z][a-z0-9-]+)(?:[:/?\s]|$)",
    )
    .unwrap()
});
static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9.])((\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}))(?:$|[^0-9.])").unwrap()
});

/// What [`Scrubber::part`] writes.
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^p\d+(\.[[:alnum:]]{1,10})?$").unwrap());
/// `-c`, `--ab`, `+x`: a switch, even if someone is called that.
static SHORT_SWITCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s"'`(;|&])([-+]{1,2}[[:alnum:]]{1,2})(?:$|[\s"'`);|&=:,])"#).unwrap()
});

/// Folders directly in a home folder whose names are standard, not personal.
const STANDARD_HOME_DIRS: &[&str] = &[
    "Applications",
    "Desktop",
    "Documents",
    "Downloads",
    "Library",
    "Movies",
    "Music",
    "Pictures",
    "Public",
];
/// Endings that make `name@2x.png` a file name rather than an email address.
const FILE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "pdf", "js", "mjs", "ts", "json", "css", "html", "txt",
    "md", "plist", "nib", "car", "tiff", "icns", "webp",
];
/// File names that say what kind of project it is, not whose.
const STANDARD_NAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "setup.py",
    "requirements.txt",
    "Makefile",
    "Gemfile",
    "go.mod",
    "node_modules",
    // Inside an app: which program it is depends on these.
    "Contents",
    "MacOS",
    "Frameworks",
    "Helpers",
    "Resources",
];
/// Under `Library`, folders holding the user's own files: names below them
/// are scrubbed again.
const LIBRARY_CONTENT: &[&[&str]] = &[
    &["Mobile Documents", "com~apple~CloudDocs"],
    &["CloudStorage", "*"],
];

pub struct Scrubber {
    keep_paths: bool,
    keep_network: bool,
    /// Original user name → replacement (`dev`, `user2`…), in the order
    /// users appear in the data (so a trace already using `dev` keeps it).
    users: BTreeMap<String, String>,
    /// This Mac's user names: given a replacement once seen.
    known_users: Vec<String>,
    /// Exact strings → replacement (full names, machine names), longest first.
    names: Vec<(String, String)>,
    /// Decoys' file names → replacement, longest first.
    decoys: Vec<(String, String)>,
    emails: HashMap<String, String>,
    /// Original website name → `site<n>.example`; longest replaced first.
    hosts: BTreeMap<String, String>,
    v4_nets: HashMap<[u8; 3], [u8; 3]>,
    v6: HashMap<Ipv6Addr, Ipv6Addr>,
    v6_nets: HashMap<[u16; 3], u16>,
    parts: HashMap<String, String>,
    /// Real IPv4 addresses that were replaced, and what took their place.
    v4: HashMap<String, String>,
    t0: Option<i64>,
    pub stats: Stats,
}

impl Scrubber {
    pub fn new(id: &Identity, keep_paths: bool, keep_network: bool) -> Self {
        let mut s = Scrubber {
            keep_paths,
            keep_network,
            users: BTreeMap::new(),
            known_users: id.users.clone(),
            names: vec![],
            decoys: vec![],
            emails: HashMap::new(),
            hosts: BTreeMap::new(),
            v4_nets: HashMap::new(),
            v6: HashMap::new(),
            v6_nets: HashMap::new(),
            parts: HashMap::new(),
            v4: HashMap::new(),
            t0: None,
            stats: Stats::default(),
        };
        for n in &id.full_names {
            s.add_name(n, "Dev User");
        }
        for n in &id.machine_names {
            s.add_name(n, "mac");
        }
        s
    }

    /// Hide these decoys: an export is made to be shared.
    fn hide_decoys(&mut self, paths: &[String]) {
        self.decoys = crate::decoys::export_names(paths);
        self.decoys.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    }

    fn add_user(&mut self, u: &str) {
        if u.is_empty() || u == "Shared" || self.users.contains_key(u) {
            return;
        }
        let fake = if self.users.is_empty() {
            "dev".to_owned()
        } else {
            format!("user{}", self.users.len() + 1)
        };
        self.users.insert(u.to_owned(), fake);
    }

    fn add_name(&mut self, n: &str, fake: &str) {
        if !n.is_empty() && !self.names.iter().any(|(o, _)| o == n) {
            self.names.push((n.to_owned(), fake.to_owned()));
            self.names.sort_by_key(|(o, _)| std::cmp::Reverse(o.len()));
        }
    }

    fn add_host(&mut self, h: &str) {
        let h = h.trim_end_matches('.').to_ascii_lowercase();
        if self.keep_network
            || h.is_empty()
            || h == "localhost"
            || h.parse::<std::net::IpAddr>().is_ok()
        {
            return;
        }
        let n = self.hosts.len() + 1;
        self.hosts
            .entry(h)
            .or_insert_with(|| format!("site{n}.example"));
    }

    /// First pass: learn every user name, website name and the start time.
    pub fn learn(&mut self, ev: &Event) {
        self.t0 = Some(self.t0.map_or(ev.ts, |t| t.min(ev.ts)));
        match &ev.kind {
            EventKind::NetConnection {
                remote_host: Some(h),
                ..
            } => self.add_host(h),
            EventKind::HostnameSeen { host, .. } => self.add_host(host),
            _ => {}
        }
        let v = serde_json::to_value(ev).unwrap_or(Value::Null);
        let mut strings = vec![];
        collect_strings(&v, &mut strings);
        for s in strings {
            for c in USERS_PATH.captures_iter(s) {
                self.add_user(&c[1]);
            }
            for u in self.known_users.clone() {
                let mut seen = false;
                replace_name(s, &u, "", |_| seen = true);
                if seen {
                    self.add_user(&u);
                }
            }
            for c in URL_HOST
                .captures_iter(s)
                .chain(URL_SHORT_HOST.captures_iter(s))
            {
                self.add_host(&c[1]);
            }
        }
    }

    /// Second pass: the scrubbed event.
    pub fn scrub(&mut self, ev: &Event) -> Result<Event> {
        self.stats.events += 1;
        let masks = |e: &Event| {
            serde_json::to_string(e)
                .unwrap_or_default()
                .matches(lk_store::redact::MASK)
                .count()
        };
        let before = masks(ev);
        let mut ev = ev.clone();
        ev.ts = EPOCH_MS + (ev.ts - self.t0.unwrap_or(ev.ts)).max(0);
        lk_store::redact::redact_event(&mut ev);
        // Addresses whose format is known (with a port, IPv6 has brackets).
        match &mut ev.kind {
            EventKind::NetConnection { remote, local, .. } => {
                *remote = self.address(remote);
                if let Some(l) = local {
                    *l = self.address(l);
                }
            }
            EventKind::HostnameSeen { ip, .. } => *ip = self.address(ip),
            _ => {}
        }
        let mut v = serde_json::to_value(&ev)?;
        self.walk(&mut v, false);
        let ev: Event =
            serde_json::from_value(v).context("scrubbed event no longer fits the schema")?;
        self.stats.tokens += masks(&ev).saturating_sub(before);
        Ok(ev)
    }

    fn walk(&mut self, v: &mut Value, command: bool) {
        match v {
            Value::String(s) => *s = self.scrub_text(s, command),
            Value::Array(a) => a.iter_mut().for_each(|x| self.walk(x, command)),
            Value::Object(o) => o
                .iter_mut()
                .filter(|(k, x)| !is_tag(k, x))
                .for_each(|(k, x)| self.walk(x, k == "args")),
            _ => {}
        }
    }

    /// Scrub one string.
    pub fn text(&mut self, s: &str) -> String {
        self.scrub_text(s, false)
    }

    /// `command`: the string is (part of) a command line, so relative paths
    /// in it are the user's file names too.
    fn scrub_text(&mut self, s: &str, command: bool) -> String {
        let mut out = s.to_owned();
        for (name, fake) in &self.decoys {
            out = replace_word(&out, name, fake, |n| self.stats.path_parts += n);
        }
        out = redact_str(&out).into_owned();
        out = EMAIL
            .replace_all(&out, |c: &regex::Captures| {
                // `icon@2x.png` is a file name, not an address.
                let tld = c[0].rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if FILE_EXTENSIONS.contains(&tld.as_str()) {
                    return c[0].to_owned();
                }
                let n = self.emails.len() + 1;
                let e = c[0].to_ascii_lowercase();
                if !self.emails.contains_key(&e) {
                    self.stats.emails += 1;
                }
                self.emails
                    .entry(e)
                    .or_insert_with(|| format!("user{n}@example.com"))
                    .clone()
            })
            .into_owned();
        out = self.paths_in_text(&out, command);
        // Full and machine names first: they can contain the user name.
        for (orig, fake) in self.names.clone() {
            if is_short(&orig) {
                continue;
            }
            out = replace_word(&out, &orig, &fake, |n| self.stats.names += n);
        }
        for (orig, fake) in self.users.clone() {
            if !is_short(&orig) {
                out = replace_word(&out, &orig, &fake, |n| self.stats.users += n);
            }
        }
        if !self.keep_network {
            let mut hosts: Vec<(String, String)> = self.hosts.clone().into_iter().collect();
            hosts.sort_by_key(|(o, _)| std::cmp::Reverse(o.len()));
            for (orig, fake) in hosts {
                out = replace_host(&out, &orig, &fake, |n| self.stats.hosts += n);
            }
            out = self.ipv4_in_text(&out);
            out = IPV6_IN_TEXT
                .replace_all(&out, |c: &regex::Captures| match c[2].parse() {
                    Ok(a) => format!("{}{}{}", &c[1], self.ipv6(a), &c[3]),
                    Err(_) => c[0].to_owned(),
                })
                .into_owned();
        }
        // Short names last, when addresses are complete and can be told apart.
        for (orig, fake) in self.users.clone() {
            if is_short(&orig) {
                out = replace_name(&out, &orig, &fake, |n| self.stats.users += n);
            }
        }
        for (orig, fake) in self.names.clone() {
            if is_short(&orig) {
                out = replace_name(&out, &orig, &fake, |n| self.stats.names += n);
            }
        }
        out
    }

    fn paths_in_text(&mut self, s: &str, command: bool) -> String {
        // A string that is itself a path may contain spaces.
        if s.starts_with("/Users/") || s.starts_with("/Volumes/") {
            return self.any_path(s);
        }
        if let Some(c) = OPTION_PATH.captures(s) {
            return format!("{}{}", &c[1], self.any_path(&c[2]));
        }
        // "/Applications/Google Chrome.app/…" has no relative path in it.
        let command = command
            && !["/Applications/", "/Library/", "/System/"]
                .iter()
                .any(|d| s.starts_with(d));
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for c in PATH_IN_TEXT.captures_iter(s) {
            let path = c
                .name("p1")
                .or(c.name("p2"))
                .or(c.name("p3"))
                .or(c.name("p4"))
                .unwrap();
            out.push_str(&self.between_paths(&s[last..path.start()], command));
            out.push_str(&self.any_path(path.as_str()));
            last = path.end();
        }
        out.push_str(&self.between_paths(&s[last..], command));
        out
    }

    fn between_paths(&mut self, s: &str, command: bool) -> String {
        if command {
            self.relative_paths(s)
        } else {
            s.to_owned()
        }
    }

    /// A path in a home folder (`/Users/x/…`, `~/…`) or on another volume.
    fn any_path(&mut self, p: &str) -> String {
        for root in ["~/", "/Volumes/"] {
            if let Some(tail) = p.strip_prefix(root) {
                return if self.keep_paths {
                    p.to_owned()
                } else {
                    format!("{root}{}", self.home_tail(tail))
                };
            }
        }
        self.home_path(p)
    }

    fn relative_paths(&mut self, s: &str) -> String {
        if self.keep_paths {
            return s.to_owned();
        }
        RELATIVE_PATH
            .replace_all(s, |c: &regex::Captures| {
                if MIME_TYPE.is_match(&c[2]) {
                    return c[0].to_owned();
                }
                format!("{}{}", &c[1], self.home_tail(&c[2]))
            })
            .into_owned()
    }

    /// `/Users/<name>/rest…` with the user and personal names replaced.
    fn home_path(&mut self, p: &str) -> String {
        let rest = &p["/Users/".len()..];
        let (user, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if user.is_empty() {
            return p.to_owned();
        }
        // /Users/Shared is a drop location, not a person's folder: kept.
        let shared = user == "Shared";
        let fake = if shared {
            user.to_owned()
        } else {
            self.add_user(user);
            self.stats.users += 1;
            self.users[user].clone()
        };
        let mut out = format!("/Users/{fake}");
        if rest.contains('/') {
            out.push('/');
            out.push_str(&if self.keep_paths || shared {
                tail.to_owned()
            } else {
                self.home_tail(tail)
            });
        }
        out
    }

    fn home_tail(&mut self, tail: &str) -> String {
        let comps: Vec<&str> = tail.split('/').collect();
        let out: Vec<String> = comps
            .iter()
            .zip(kept_parts(&comps))
            .map(
                |(c, keep)| {
                    if keep {
                        (*c).to_owned()
                    } else {
                        self.part(c)
                    }
                },
            )
            .collect();
        out.join("/")
    }

    fn part(&mut self, c: &str) -> String {
        if let Some(f) = self.parts.get(c) {
            return f.clone();
        }
        let ext = c.rsplit_once('.').map(|(_, e)| e).filter(|e| {
            !e.is_empty() && e.len() <= 10 && e.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        let n = self.parts.len() + 1;
        let fake = match ext {
            Some(e) => format!("p{n}.{e}"),
            None => format!("p{n}"),
        };
        self.stats.path_parts += 1;
        self.parts.insert(c.to_owned(), fake.clone());
        fake
    }

    /// `ip`, `ip:port` or `[v6]:port`.
    fn address(&mut self, a: &str) -> String {
        if self.keep_network {
            return a.to_owned();
        }
        let (host, port) = match a.rsplit_once(':') {
            Some((h, p))
                if p.parse::<u16>().is_ok() && (h.starts_with('[') || !h.contains(':')) =>
            {
                (h, Some(p))
            }
            _ => (a, None),
        };
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        // IPv4 is mapped with all other text, in one place, so never twice.
        let Ok(v6) = bare.parse::<Ipv6Addr>() else {
            return a.to_owned();
        };
        let mapped = self.ipv6(v6).to_string();
        match port {
            Some(p) => format!("[{mapped}]:{p}"),
            None => mapped,
        }
    }

    fn ipv4_in_text(&mut self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        let mut at = 0;
        while let Some(c) = IPV4.captures_at(s, at) {
            let m = c.get(1).unwrap();
            let oct: Option<Vec<u8>> = (2..=5).map(|i| c[i].parse::<u8>().ok()).collect();
            at = m.end();
            let Some(o) = oct else { continue };
            let o = [o[0], o[1], o[2], o[3]];
            if is_kept_v4(o) {
                continue;
            }
            out.push_str(&s[last..m.start()]);
            let next = self.v4_nets.len();
            let net = *self.v4_nets.entry([o[0], o[1], o[2]]).or_insert_with(|| {
                // 198.18.0.0/15 (benchmarking) then 100.64.0.0/10: never real servers.
                if next < 512 {
                    [198, 18 + (next / 256) as u8, (next % 256) as u8]
                } else {
                    let n = next - 512;
                    [100, 64 + ((n / 256) % 64) as u8, (n % 256) as u8]
                }
            });
            self.stats.addresses += 1;
            let fake = format!("{}.{}.{}.{}", net[0], net[1], net[2], o[3]);
            out.push_str(&fake);
            self.v4.insert(m.as_str().to_owned(), fake);
            last = m.end();
        }
        out.push_str(&s[last..]);
        out
    }

    fn ipv6(&mut self, a: Ipv6Addr) -> Ipv6Addr {
        if a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80 {
            return a;
        }
        // The documentation range: never a real server, and what we map to,
        // so an address that was already replaced stays as it is.
        if a.segments()[..2] == [0x2001, 0xdb8] {
            return a;
        }
        if let Some(m) = self.v6.get(&a) {
            return *m;
        }
        let s = a.segments();
        // Past 65,535 addresses numbers repeat; never a reason to stop.
        let nets = self.v6_nets.len() as u16;
        let net = *self
            .v6_nets
            .entry([s[0], s[1], s[2]])
            .or_insert(nets.wrapping_add(1));
        let host = (self.v6.len() as u16).wrapping_add(1);
        let m = Ipv6Addr::new(0x2001, 0xdb8, net, 0, 0, 0, 0, host);
        self.stats.addresses += 1;
        self.v6.insert(a, m);
        m
    }

    /// Strings that must not survive the export, for the final check.
    pub fn private_strings(&self, id: &Identity) -> Vec<String> {
        let mut v: Vec<String> = self
            .users
            .keys()
            .chain(id.users.iter())
            .chain(id.full_names.iter())
            .chain(id.machine_names.iter())
            .filter(|s| !s.is_empty() && !matches!(s.as_str(), "dev" | "mac"))
            .cloned()
            .collect();
        if !self.keep_network {
            v.extend(self.hosts.keys().cloned());
        }
        v.extend(self.emails.keys().cloned());
        v.extend(self.decoys.iter().map(|(n, _)| n.clone()));
        v.sort();
        v.dedup();
        v
    }

    /// Private strings still in the scrubbed events.
    fn leaks(&self, id: &Identity, events: &[Event]) -> Vec<String> {
        let values: Vec<Value> = events
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .collect();
        let mut strings = vec![];
        values.iter().for_each(|v| collect_strings(v, &mut strings));
        let mut out: Vec<String> = self
            .private_strings(id)
            .into_iter()
            .filter(|p| {
                strings.iter().any(|s| {
                    let mut found = false;
                    replace_name(s, p, "", |_| found = true);
                    found
                })
            })
            .collect();
        for s in strings {
            if !self.keep_network {
                self.leaked_addresses(s, &mut out);
            }
            if !self.keep_paths {
                self.leaked_parts(s, &mut out);
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Real addresses still in `s`. A trace exported before can hold our own
    /// replacements, which are fine.
    fn leaked_addresses(&self, s: &str, out: &mut Vec<String>) {
        let mut at = 0;
        while let Some(m) = IPV4.captures_at(s, at).and_then(|c| c.get(1)) {
            at = m.end();
            if self.v4.contains_key(m.as_str()) && !self.v4.values().any(|f| f == m.as_str()) {
                out.push(m.as_str().to_owned());
            }
        }
        for t in s.split(|c: char| !c.is_ascii_hexdigit() && c != ':') {
            if t.parse().is_ok_and(|a: Ipv6Addr| self.v6.contains_key(&a)) {
                out.push(t.to_owned());
            }
        }
    }

    /// File and folder names still in a home folder's or volume's path. Looks
    /// for those paths anywhere, more simply than the scrubber does, so what
    /// that didn't recognise shows up here.
    fn leaked_parts(&self, s: &str, out: &mut Vec<String>) {
        for (root, skip) in [("/Users/", 1), ("/Volumes/", 0), ("~/", 0)] {
            for (i, _) in s.match_indices(root) {
                let rest = &s[i + root.len()..];
                // A string that is itself a path may contain spaces.
                let path = if i == 0 {
                    rest
                } else {
                    rest.split(|c: char| c.is_whitespace() || "\"':;,=|&<>()".contains(c))
                        .next()
                        .unwrap_or("")
                };
                if path.starts_with("Shared/") && skip == 1 {
                    continue;
                }
                let tail: Vec<&str> = path.split('/').skip(skip).collect();
                for (c, keep) in tail.iter().zip(kept_parts(&tail)) {
                    if !keep && !PLACEHOLDER.is_match(c) {
                        out.push((*c).to_owned());
                    }
                }
            }
        }
    }
}

/// Which parts of a path below a home folder aren't personal and stay.
fn kept_parts(comps: &[&str]) -> Vec<bool> {
    let mut out = Vec::with_capacity(comps.len());
    // Index from which names are kept as they are.
    let mut keep_from: Option<usize> = None;
    let mut library_at: Option<usize> = None;
    for (i, c) in comps.iter().enumerate() {
        let keep = keep_from.is_some_and(|k| i >= k)
            || c.is_empty()
            || *c == "."
            || *c == ".."
            || (i == 0 && STANDARD_HOME_DIRS.contains(c))
            || STANDARD_NAMES.contains(c)
            || c.starts_with('.');
        if keep_from.is_none() {
            if i == 0 && *c == "Library" {
                library_at = Some(0);
                keep_from = Some(1);
            } else if *c == "node_modules"
                || (c.starts_with('.') && *c != "." && *c != ".." && *c != ".Trash")
            {
                keep_from = Some(i + 1);
            }
        }
        // iCloud Drive and cloud-storage folders hold the user's own files.
        if let Some(l) = library_at {
            for pat in LIBRARY_CONTENT {
                let end = l + pat.len();
                if i == end
                    && comps.len() > end
                    && pat
                        .iter()
                        .zip(&comps[l + 1..=end])
                        .all(|(p, c)| *p == "*" || p == c)
                {
                    keep_from = None;
                    library_at = None;
                }
            }
        }
        out.push(keep);
    }
    out
}

/// Too short to replace wherever it stands as a word.
fn is_short(name: &str) -> bool {
    name.chars().count() < 3
}

/// Leakky's own fixed values (event types and the like), never anyone's name.
/// Changing one would make the event unreadable.
fn is_tag(key: &str, v: &Value) -> bool {
    fn known<T: serde::de::DeserializeOwned>(v: &Value) -> bool {
        serde_json::from_value::<T>(v.clone()).is_ok()
    }
    match key {
        "type" | "kind" => v.is_string(),
        "source" | "sensor" => known::<lk_schema::Source>(v),
        "access" => known::<lk_schema::FileAccess>(v),
        "proto" => known::<lk_schema::NetProto>(v),
        "change" => known::<lk_schema::Change>(v),
        "confidence" => known::<lk_schema::Confidence>(v),
        _ => false,
    }
}

fn is_kept_v4(o: [u8; 4]) -> bool {
    o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254) || o == [255, 255, 255, 255]
}

fn collect_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(o) => o
            .iter()
            .filter(|(k, x)| !is_tag(k, x))
            .for_each(|(_, x)| collect_strings(x, out)),
        _ => {}
    }
}

/// Replace `word` where it isn't part of a longer letters-and-digits run.
fn replace_word(s: &str, word: &str, with: &str, mut count: impl FnMut(usize)) -> String {
    let joins = |c: char| c.is_alphanumeric();
    replace_bounded(s, word, with, joins, joins, &mut count)
}

/// Replace a person's or Mac's name. A short one can also be a switch or part
/// of an IP address, which stay as they are.
fn replace_name(s: &str, name: &str, with: &str, mut count: impl FnMut(usize)) -> String {
    if !is_short(name) {
        return replace_word(s, name, with, count);
    }
    let mut keep: Vec<std::ops::Range<usize>> = vec![];
    for (re, group) in [(&*SHORT_SWITCH, 1), (&*IPV4, 1), (&*IPV6_IN_TEXT, 2)] {
        let mut at = 0;
        while let Some(m) = re.captures_at(s, at).and_then(|c| c.get(group)) {
            // From the end of the match itself: the space after it can start the next.
            at = m.end();
            if group == 1 || m.as_str().parse::<Ipv6Addr>().is_ok() {
                keep.push(m.range());
            }
        }
    }
    keep.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for r in keep {
        if r.start >= last {
            out.push_str(&replace_word(&s[last..r.start], name, with, &mut count));
            out.push_str(&s[r.clone()]);
            last = r.end;
        }
    }
    out.push_str(&replace_word(&s[last..], name, with, &mut count));
    out
}

/// Replace a website name, also as the end of a longer name
/// (`api.github.com` → `api.site1.example`), but not inside another word.
fn replace_host(s: &str, host: &str, with: &str, mut count: impl FnMut(usize)) -> String {
    replace_bounded(
        s,
        host,
        with,
        |c| c.is_ascii_alphanumeric() || c == '-',
        |c| c.is_ascii_alphanumeric() || c == '-' || c == '.',
        &mut count,
    )
}

fn replace_bounded(
    s: &str,
    word: &str,
    with: &str,
    joins_before: impl Fn(char) -> bool,
    joins: impl Fn(char) -> bool,
    count: &mut impl FnMut(usize),
) -> String {
    if word.is_empty() || (word == with && !with.is_empty()) {
        return s.to_owned();
    }
    let lower_s = s.to_lowercase();
    let lower_w = word.to_lowercase();
    // Case-insensitive search only when lowercasing keeps byte offsets.
    let (hay, needle) = if lower_s.len() == s.len() && lower_w.len() == word.len() {
        (lower_s.as_str(), lower_w.as_str())
    } else {
        (s, word)
    };
    let mut out = String::with_capacity(s.len());
    let (mut last, mut n) = (0, 0);
    for (i, _) in hay.match_indices(needle) {
        if i < last {
            continue;
        }
        let end = i + needle.len();
        let before = s[..i].chars().next_back();
        let after = s[end..].chars().next();
        // A trailing "." followed by nothing joining is punctuation, not a longer name.
        let after_joins = after.is_some_and(|c| {
            joins(c) && !(c == '.' && !s[end + 1..].chars().next().is_some_and(&joins))
        });
        if before.is_some_and(&joins_before) || after_joins {
            continue;
        }
        out.push_str(&s[last..i]);
        out.push_str(with);
        last = end;
        n += 1;
    }
    out.push_str(&s[last..]);
    if n > 0 {
        count(n);
    }
    out
}

fn read_file(path: &Path) -> Result<Vec<Event>> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (mut events, mut bad, mut unsupported) = (vec![], 0usize, 0usize);
    for (n, line) in BufReader::new(f).lines().enumerate() {
        let line = line.with_context(|| format!("reading {}", path.display()))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match crate::replay::parse_line(line) {
            Ok(crate::replay::Line::Event(e)) => events.push(*e),
            Ok(crate::replay::Line::Unsupported) => unsupported += 1,
            // Never echo the line: it is unscrubbed.
            Err(_) => {
                bad += 1;
                if bad <= 5 {
                    eprintln!("{}:{}: skipped (not a Leakky event)", path.display(), n + 1);
                }
            }
        }
        if events.len() > MAX_EVENTS {
            bail!("more than {MAX_EVENTS} events: export a shorter recording");
        }
    }
    if bad + unsupported > 0 {
        eprintln!("skipped {bad} unreadable and {unsupported} unsupported eslogger lines");
    }
    Ok(events)
}

fn read_alert(db: &Path, id: i64) -> Result<Vec<Event>> {
    let store = lk_store::Store::open_readonly(db).with_context(|| {
        if lk_sensors::is_root() {
            "opening the database".to_owned()
        } else {
            "opening the database (it's root-only: try `sudo leakky export --alert …`)".to_owned()
        }
    })?;
    let Some((_, findings)) = store.alert(id)? else {
        bail!("no alert {id} in {}", db.display());
    };
    let mut seen = HashSet::new();
    let mut events = vec![];
    let mut push = |v: Value| {
        if let Ok(e) = serde_json::from_value::<Event>(v) {
            let key = serde_json::to_string(&e).unwrap_or_default();
            if seen.insert(key) {
                events.push(e);
            }
        }
    };
    for f in findings {
        for eid in f.event_ids {
            if let Some(e) = store.event(eid)? {
                push(e.event);
            }
        }
        if let Value::Array(steps) = f.steps {
            steps.into_iter().for_each(&mut push);
        }
    }
    if events.is_empty() {
        bail!("alert {id} has no stored evidence left (it may have been cleaned up)");
    }
    events.sort_by_key(|e| e.ts);
    Ok(events)
}

/// For files, which may come from another computer. Folders that are the same
/// on a Mac (/tmp, /opt) say nothing, but hold no more there than here.
fn from_linux(events: &[Event]) -> bool {
    const ONLY_THERE: [&str; 7] = [
        "/media/",
        "/mnt/",
        "/srv/",
        "/run/",
        "/proc/",
        "/snap/",
        "/usr/lib/systemd/",
    ];
    // At the start of a path, not further in: a Mac has /var/run.
    let starts = |t: &str, at: usize| {
        !t[..at].ends_with(|c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '~'))
    };
    events.iter().any(|e| {
        e.source == Source::Kernel
            || serde_json::to_string(e).map_or(true, |t| {
                // Home folders count anywhere, as in `-I/home/…`.
                t.contains("/home/")
                    || t.match_indices("/root/")
                        .any(|(at, _)| !t[..at].ends_with("/var"))
                    || ONLY_THERE
                        .iter()
                        .any(|p| t.match_indices(p).any(|(at, _)| starts(&t, at)))
            })
    })
}

pub fn run(o: Options) -> Result<bool> {
    // Alerts are this computer's own, whatever is in them.
    let own = matches!(o.input, Input::Alert { .. });
    let (events, what) = match o.input {
        Input::File(p) => (
            read_file(p)?,
            format!(
                "file {}",
                p.file_name().map_or("".into(), |n| n.to_string_lossy())
            ),
        ),
        Input::Alert { db, id } => (read_alert(db, id)?, format!("alert {id}")),
    };
    // The scrubber only knows macOS paths so far.
    if (own && cfg!(target_os = "linux")) || from_linux(&events) {
        bail!("this was recorded on Linux, and Leakky can't hide the names in Linux paths yet. Nothing was exported");
    }
    let id = Identity::local();
    let mut s = Scrubber::new(&id, o.keep_paths, o.keep_network);
    match crate::decoys::paths(o.data_dir) {
        Ok(p) => s.hide_decoys(&p),
        Err(_) => eprintln!(
            "note: if you planted decoys, this can't hide their names without root: use `sudo leakky export …`"
        ),
    }
    events.iter().for_each(|e| s.learn(e));
    let mut scrubbed = Vec::with_capacity(events.len());
    for e in &events {
        scrubbed.push(s.scrub(e)?);
    }
    let out = scrubbed
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;

    let what = s.text(&what);
    let mut kept = vec![];
    if o.keep_paths {
        kept.push("file and folder names");
    }
    if o.keep_network {
        kept.push("website names and addresses");
    }
    let stdout = std::io::stdout();
    let mut w = stdout.lock();
    writeln!(
        w,
        "# Leakky export of {what}: {} events, leakky {}",
        out.len(),
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(
        w,
        "# Scrubbed: tokens, user and Mac names, email addresses{}{}; times start at 2025-01-01.",
        if o.keep_paths {
            ""
        } else {
            ", personal file and folder names"
        },
        if o.keep_network {
            ""
        } else {
            ", website names and IP addresses"
        }
    )?;
    if !kept.is_empty() {
        writeln!(w, "# Kept as recorded (--keep-*): {}.", kept.join(", "))?;
    }
    writeln!(
        w,
        "# Read it before sharing: a scrubber can't know every private word."
    )?;
    writeln!(w, "# Reproduce with: leakky replay <this file>")?;
    for l in &out {
        writeln!(w, "{l}")?;
    }
    w.flush()?;

    let st = &s.stats;
    eprintln!(
        "exported {} events · replaced {} user names, {} other names, {} emails, {} website names, {} addresses, {} file/folder names · {} tokens redacted",
        st.events, st.users, st.names, st.emails, st.hosts, st.addresses, st.path_parts, st.tokens
    );

    // Final check: nothing known-private may survive.
    let leaks = s.leaks(&id, &scrubbed);
    if leaks.is_empty() {
        eprintln!(
            "check: no known names, addresses or personal file names left. This can't catch everything: commands are \
             exported as typed apart from what was recognised, and web address paths are kept. Read those before sharing."
        );
        Ok(true)
    } else {
        eprintln!(
            "WARNING: {} private value(s) still appear in the export: {}. Don't share it as is; edit them out by hand.",
            leaks.len(),
            leaks.join(", ")
        );
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lk_schema::{FileAccess, NetProto, ProcessRef, Source};

    fn id() -> Identity {
        Identity {
            users: vec!["alice".into()],
            full_names: vec!["Alice Liddell".into()],
            machine_names: vec!["Alices-MacBook-Pro".into()],
        }
    }

    fn ev(ts: i64, exe: &str, args: &[&str], kind: EventKind) -> Event {
        Event {
            v: 1,
            ts,
            source: Source::Es,
            process: ProcessRef {
                pid: 10,
                exe: Some(exe.into()),
                args: args.iter().map(|s| s.to_string()).collect(),
                cwd: Some("/Users/alice/clients/Acme Corp/secret-app".into()),
                ..Default::default()
            },
            kind,
            attribution: None,
        }
    }

    fn open(path: &str) -> EventKind {
        EventKind::FileOpen {
            path: path.into(),
            access: FileAccess::Read,
        }
    }

    fn scrub_all(evs: &[Event], keep_paths: bool, keep_net: bool) -> (Vec<Event>, Scrubber) {
        let mut s = Scrubber::new(&id(), keep_paths, keep_net);
        evs.iter().for_each(|e| s.learn(e));
        let out = evs.iter().map(|e| s.scrub(e).unwrap()).collect();
        (out, s)
    }

    fn path(e: &Event) -> &str {
        match &e.kind {
            EventKind::FileOpen { path, .. } => path,
            _ => panic!(),
        }
    }

    #[test]
    fn linux_recordings_are_told_apart() {
        let open = |p: &str| EventKind::FileOpen {
            path: p.into(),
            access: lk_schema::FileAccess::Read,
        };
        let linux = |p: &str| from_linux(&[ev(1, "/bin/cat", &[], open(p))]);
        assert!(linux("/home/alice/.ssh/id_rsa"));
        assert!(linux("/root/client-x/.env"));
        assert!(!linux("/Users/alice/.ssh/id_rsa"));
        assert!(!linux("/private/var/root/.ssh/id_rsa"));
        for p in [
            "/srv/client-x/.env",
            "/media/alice/Client X/a",
            "/mnt/client-x/a",
            "-I/home/alice/x",
        ] {
            assert!(linux(p), "{p}");
        }
        for p in [
            "/private/var/run/x",
            "/Users/alice/mnt/x",
            "/Users/alice/a b/x",
            "/tmp/x",
        ] {
            assert!(!linux(p), "{p}");
        }
        // whatever its paths are
        let mut e = ev(1, "/opt/x", &[], open("/tmp/x"));
        assert!(!from_linux(std::slice::from_ref(&e)));
        e.source = Source::Kernel;
        assert!(from_linux(&[e]));
    }

    #[test]
    fn decoys_are_never_named() {
        let read = |path: &str| {
            ev(
                1,
                "/bin/cat",
                &["cat", "old-nas.pem", "--key=~/.ssh/OLD-NAS.pem"],
                EventKind::FileOpen {
                    path: path.into(),
                    access: FileAccess::Read,
                },
            )
        };
        let events = [
            read("/Users/alice/.ssh/old-nas.pem"),
            read("/Users/alice/.ssh/id_ed25519"),
        ];
        for keep_paths in [false, true] {
            let mut s = Scrubber::new(&id(), keep_paths, false);
            s.hide_decoys(&["/Users/alice/.ssh/old-nas.pem".into()]);
            events.iter().for_each(|e| s.learn(e));
            let out: Vec<Event> = events.iter().map(|e| s.scrub(e).unwrap()).collect();
            let text = serde_json::to_string(&out).unwrap();
            assert!(!text.to_lowercase().contains("old-nas"), "{text}");
            assert!(text.contains("/Users/dev/.ssh/decoy1.pem"), "{text}");
            assert!(text.contains(".ssh/id_ed25519"), "{text}");
            assert!(s.leaks(&id(), &out).is_empty());
            // and the final check would notice one that was missed
            assert_eq!(
                s.leaks(&id(), &events[..1])
                    .iter()
                    .filter(|l| *l == "old-nas.pem")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn names_inside_commands_are_hidden() {
        let run = |cmd: &str| {
            let mut e = ev(1, "/bin/sh", &["sh", "-c", cmd], open("/tmp/x"));
            e.process.cwd = None;
            let (out, _) = scrub_all(&[e], false, false);
            out[0].process.args[2].clone()
        };
        for cmd in [
            "cat '/Users/alice/clients/Acme Corp/Merger Plan.docx'",
            "cat \"/Users/alice/clients/Acme Corp/Merger Plan.docx\"",
            "cat /Users/alice/clients/Acme\\ Corp/Merger\\ Plan.docx",
            "cat ~/clients/Acme/Merger.docx",
            "cd clients/Acme && ls",
            "--file=/Users/alice/Acme Corp/Merger Plan.docx",
            "cat '/Volumes/Acme Corp/Merger Plan.docx'",
            "/bin/cat clients/Acme/Merger.docx",
            "open file:///Users/alice/clients/Acme/Merger.docx",
            "file:///Volumes/Acme/Merger.docx",
            "-I/Users/alice/clients/Acme Corp/include",
            "cc -I/Users/alice/clients/Acme/include -L/Volumes/Acme/lib x.c",
            "/System/Volumes/Data/Users/alice/Acme Corp/Merger Plan.docx",
            "cat /System/Volumes/Data/Users/alice/clients/Acme/plan.key",
            "git clone git@github.com:Acme/Merger.git",
            "curl http://acme/x",
            "ping 2606:4700::6810:84e5",
        ] {
            let got = run(cmd).to_lowercase();
            for bad in ["acme", "corp", "merger", "plan", "clients", "alice", "2606"] {
                assert!(!got.contains(bad), "{bad} in {got}");
            }
        }
        // What detection needs is unchanged.
        for cmd in [
            "npx -y @acme/mcp-server",
            "curl -H 'Content-Type: application/json' -d @~/.aws/credentials",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "cat ~/Library/Keychains/login.keychain-db",
            "date 10:20:30",
        ] {
            assert_eq!(run(cmd), cmd);
        }
    }

    #[test]
    fn keeps_what_rules_need_and_hides_personal_names() {
        let (out, _) = scrub_all(
            &[
                ev(1, "/bin/cat", &[], open("/Users/alice/.ssh/id_ed25519")),
                ev(
                    2,
                    "/bin/cat",
                    &[],
                    open("/Users/alice/Library/Application Support/Google/Chrome/Default/Cookies"),
                ),
                ev(
                    3,
                    "/bin/cat",
                    &[],
                    open("/Users/alice/clients/Acme Corp/secret-app/.env"),
                ),
                ev(
                    4,
                    "/bin/cat",
                    &[],
                    open("/Users/alice/Documents/taxes/2024 return.kdbx"),
                ),
                ev(
                    5,
                    "/bin/cat",
                    &[],
                    open(
                        "/Users/alice/clients/Acme Corp/secret-app/node_modules/left-pad/index.js",
                    ),
                ),
                ev(
                    6,
                    "/bin/cat",
                    &[],
                    open(
                        "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/Diary/today.txt",
                    ),
                ),
                ev(7, "/bin/cat", &[], open("/Users/Shared/x/payload")),
                ev(
                    8,
                    "/bin/cat",
                    &[],
                    open("/Users/bob/Downloads/invoice.pdf.app"),
                ),
            ],
            false,
            false,
        );
        let p: Vec<&str> = out.iter().map(path).collect();
        assert_eq!(p[0], "/Users/dev/.ssh/id_ed25519");
        assert_eq!(
            p[1],
            "/Users/dev/Library/Application Support/Google/Chrome/Default/Cookies"
        );
        assert!(
            p[2].starts_with("/Users/dev/p") && p[2].ends_with("/.env"),
            "{}",
            p[2]
        );
        assert!(!p[2].contains("Acme") && !p[2].contains("secret-app"));
        assert!(
            p[3].starts_with("/Users/dev/Documents/p") && p[3].ends_with(".kdbx"),
            "{}",
            p[3]
        );
        assert!(!p[3].contains("taxes") && !p[3].contains("return"));
        assert!(
            p[4].ends_with("/node_modules/left-pad/index.js"),
            "{}",
            p[4]
        );
        assert!(
            p[5].starts_with("/Users/dev/Library/Mobile Documents/com~apple~CloudDocs/p"),
            "{}",
            p[5]
        );
        assert!(!p[5].contains("Diary"));
        assert!(p[6].starts_with("/Users/Shared/"));
        assert!(p[7].starts_with("/Users/user2/Downloads/p"), "{}", p[7]);
        // The same folder gets the same name everywhere, including in cwd.
        let cwd = out[0].process.cwd.as_deref().unwrap();
        assert!(p[2].starts_with(cwd), "{cwd} vs {}", p[2]);
    }

    #[test]
    fn names_tokens_emails_and_time() {
        let (out, s) = scrub_all(
            &[
                ev(
                    1_700_000_000_000,
                    "/usr/bin/git",
                    &[
                        "git",
                        "commit",
                        "--author=Alice Liddell <alice@corp.example.org>",
                        "-m",
                        "built on Alices-MacBook-Pro by alice",
                        "--token",
                        "plainsecret",
                        "ghp_abcdefghijklmnopqrstuvwxyz0123",
                    ],
                    open("/tmp/x"),
                ),
                ev(
                    1_700_000_005_000,
                    "/bin/ls",
                    &["ls", "malice", "alice-notes"],
                    open("/tmp/y"),
                ),
            ],
            false,
            false,
        );
        let a = out[0].process.args.join(" ");
        for bad in ["Alice", "alice@", "Alices-MacBook", "plainsecret", "ghp_"] {
            assert!(!a.contains(bad), "{bad} in {a}");
        }
        assert!(
            a.contains("Dev User <user1@example.com>") && a.contains("built on mac by dev"),
            "{a}"
        );
        // Only the whole word: "malice" isn't the user.
        assert_eq!(out[1].process.args, ["ls", "malice", "dev-notes"]);
        assert_eq!((out[0].ts, out[1].ts), (EPOCH_MS, EPOCH_MS + 5_000));
        assert!(s.stats.tokens >= 2);
    }

    #[test]
    fn short_names_are_hidden_too() {
        let id = Identity {
            users: vec!["al".into(), "c".into()],
            full_names: vec!["Bo".into()],
            machine_names: vec!["m1".into(), "李".into()],
        };
        let run = |id: &Identity, args: &[&str], keep: bool| {
            let mut e = ev(1, "/bin/sh", args, open("/tmp/file"));
            e.process.cwd = None;
            let mut s = Scrubber::new(id, keep, keep);
            s.learn(&e);
            let out = s.scrub(&e).unwrap();
            assert_eq!(s.leaks(id, std::slice::from_ref(&out)), [""; 0]);
            // The check itself notices them.
            (out.process.args.clone(), s.leaks(id, &[e]))
        };
        for keep in [false, true] {
            let (got, before) = run(
                &id,
                &[
                    "chown al:staff x",
                    "by Bo on M1 (李), -u al",
                    "--user=al",
                    "backup-al.tar",
                ],
                keep,
            );
            assert_eq!(
                got,
                [
                    "chown dev:staff x",
                    "by Dev User on mac (mac), -u dev",
                    "--user=dev",
                    "backup-dev.tar"
                ]
            );
            assert_eq!(before, ["Bo", "al", "m1", "李"]);
        }
        // Not names: switches, addresses, parts of words.
        let id = Identity {
            users: vec![
                "c".into(),
                "al".into(),
                "x".into(),
                "ed".into(),
                "10".into(),
            ],
            ..Default::default()
        };
        for keep in [false, true] {
            let same = ["-c", "ls -al -c", "chmod +x also", "fe80::ed", "127.0.0.10"];
            let (got, before) = run(&id, &same, keep);
            assert_eq!(got, same);
            assert!(before.is_empty(), "no false alarm: {before:?}");
        }
    }

    /// The final check is there for what the scrubber gets wrong, so it's
    /// tried here on events that weren't scrubbed at all.
    #[test]
    fn final_check_finds_paths_and_addresses() {
        let mut e = ev(
            1,
            "/bin/sh",
            &[
                "cat /Users/alice/clients/plan.txt; ping 203.0.113.5",
                "x/Volumes/Backup/Diary.txt",
                "ping 2606:4700::1111 && ls ~/node_modules/left-pad",
                "/Users/alice/Library/Application Support/App",
                "/Users/Shared/tool",
            ],
            open("/Users/alice/Acme Corp/x.key"),
        );
        e.process.cwd = None;
        let leaks = |keep_paths, keep_net| {
            let (out, s) = scrub_all(std::slice::from_ref(&e), keep_paths, keep_net);
            assert_eq!(s.leaks(&id(), &out), [""; 0]);
            // Exporting an export must not raise an alarm either.
            let (again, s2) = scrub_all(&out, keep_paths, keep_net);
            assert_eq!(s2.leaks(&id(), &again), [""; 0]);
            s.leaks(&id(), std::slice::from_ref(&e))
        };
        let names = [
            "Acme Corp",
            "Backup",
            "Diary.txt",
            "alice",
            "clients",
            "plan.txt",
            "x.key",
        ];
        let mut all = vec!["203.0.113.5", "2606:4700::1111"];
        all.extend(names);
        assert_eq!(leaks(false, false), all);
        assert_eq!(leaks(false, true), names);
        assert_eq!(leaks(true, true), ["alice"]);
    }

    /// A name that is also one of Leakky's own values must not break the event.
    #[test]
    fn names_never_change_event_types() {
        for name in ["es", "net", "tcp", "connection"] {
            let id = Identity {
                users: vec![name.into()],
                ..Default::default()
            };
            let e = ev(
                1,
                "/bin/sh",
                &[&format!("hi {name}")],
                EventKind::NetConnection {
                    proto: NetProto::Tcp,
                    local: None,
                    remote: "203.0.113.5:443".into(),
                    remote_host: None,
                    state: None,
                },
            );
            let mut s = Scrubber::new(&id, false, false);
            s.learn(&e);
            let out = s.scrub(&e).unwrap();
            assert_eq!(out.process.args, ["hi dev"]);
            assert!(matches!(out.kind, EventKind::NetConnection { .. }));
            assert_eq!(s.leaks(&id, &[out]), [""; 0]);
        }
    }

    #[test]
    fn network_is_consistent_and_keeps_its_shape() {
        let conn = |remote: &str, host: Option<&str>| EventKind::NetConnection {
            proto: NetProto::Tcp,
            local: Some("192.168.1.23:50000".into()),
            remote: remote.into(),
            remote_host: host.map(Into::into),
            state: None,
        };
        let (out, s) = scrub_all(
            &[
                ev(
                    1,
                    "/usr/bin/curl",
                    &["curl", "https://paste.evil.example.net/up?x=1"],
                    conn("203.0.113.7:443", Some("paste.evil.example.net")),
                ),
                ev(
                    2,
                    "/usr/bin/curl",
                    &["curl", "https://paste.evil.example.net/again"],
                    conn("203.0.113.9:443", None),
                ),
                ev(
                    3,
                    "/usr/bin/nc",
                    &["nc", "127.0.0.1", "8080"],
                    conn("[2606:4700::6810:84e5]:443", None),
                ),
                ev(
                    4,
                    "/usr/bin/x",
                    &[],
                    EventKind::HostnameSeen {
                        ip: "203.0.113.7".into(),
                        host: "paste.evil.example.net".into(),
                        via: "dns".into(),
                    },
                ),
            ],
            false,
            false,
        );
        let r = |e: &Event| match &e.kind {
            EventKind::NetConnection {
                remote,
                remote_host,
                local,
                ..
            } => (remote.clone(), remote_host.clone(), local.clone()),
            _ => panic!(),
        };
        let (r0, h0, l0) = r(&out[0]);
        let (r1, _, _) = r(&out[1]);
        let (r2, _, _) = r(&out[2]);
        // Same /24 stays the same /24; host octet and port kept.
        let net = |r: &str| r.rsplit_once('.').unwrap().0.to_owned();
        assert!(r0.starts_with("198.18.") && r0.ends_with(".7:443"), "{r0}");
        assert_eq!((net(&r0), r1.ends_with(".9:443")), (net(&r1), true));
        assert_eq!(h0.as_deref(), Some("site1.example"));
        assert!(!l0.unwrap().starts_with("192.168."));
        assert!(
            r2.starts_with("[2001:db8:") && r2.ends_with("]:443"),
            "{r2}"
        );
        assert_eq!(out[0].process.args[1], "https://site1.example/up?x=1");
        assert_eq!(out[1].process.args[1], "https://site1.example/again");
        assert_eq!(
            out[2].process.args[1], "127.0.0.1",
            "loopback is kept: rules care"
        );
        match &out[3].kind {
            EventKind::HostnameSeen { ip, host, .. } => {
                assert_eq!(
                    (format!("{ip}:443"), host.as_str()),
                    (r0.clone(), "site1.example")
                )
            }
            _ => panic!(),
        }
        assert!(s
            .private_strings(&id())
            .contains(&"paste.evil.example.net".to_owned()));
    }

    #[test]
    fn keep_flags() {
        let e = ev(
            1,
            "/usr/bin/curl",
            &["curl", "https://github.com/x"],
            EventKind::NetConnection {
                proto: NetProto::Tcp,
                local: None,
                remote: "140.82.112.3:443".into(),
                remote_host: Some("github.com".into()),
                state: None,
            },
        );
        let (out, _) = scrub_all(&[e], true, true);
        assert_eq!(out[0].process.args[1], "https://github.com/x");
        assert_eq!(
            out[0].process.cwd.as_deref(),
            Some("/Users/dev/clients/Acme Corp/secret-app")
        );
        match &out[0].kind {
            EventKind::NetConnection { remote, .. } => assert_eq!(remote, "140.82.112.3:443"),
            _ => panic!(),
        }
    }

    /// Anything other programs control ends up here: odd bytes, huge
    /// strings and look-alikes must not panic or slip through.
    #[test]
    fn hostile_input() {
        let long = format!("/Users/alice/{}", "é/".repeat(5000));
        let cases = [
            "/Users/",
            "/Users//",
            "/Users/alice",
            "/Users/ALICE/x",
            "/Users/alice/../../etc/passwd",
            "/Users/alice/a\u{0}b/c",
            "x/Users/alice/y",
            "999.1.1.1 1.2.3 1.2.3.4.5 ::: [::1]:x",
            "İstanbul alice ǅ",
            "@@@.com alice@ @x.co",
            "\u{202e}alice",
            long.as_str(),
        ];
        let mut s = Scrubber::new(&id(), false, false);
        for c in cases {
            let e = ev(1, c, &[c], open(c));
            s.learn(&e);
            let out = s.scrub(&e).unwrap();
            let all = serde_json::to_string(&out).unwrap();
            assert!(
                !all.contains("/Users/alice") && !all.contains("Users/ALICE/"),
                "{c}: {all}"
            );
        }
        assert_eq!(s.address("not an address"), "not an address");
        assert_eq!(s.address("[fe80::1]:22"), "[fe80::1]:22");
    }

    #[test]
    fn bounded_replace() {
        let mut n = 0;
        assert_eq!(
            replace_host("see github.com.", "github.com", "s.example", |c| n += c),
            "see s.example."
        );
        assert_eq!(
            replace_host("api.github.com", "github.com", "s.example", |_| ()),
            "api.s.example"
        );
        assert_eq!(
            replace_host("notgithub.com", "github.com", "s.example", |_| ()),
            "notgithub.com"
        );
        assert_eq!(
            replace_host("github.community", "github.com", "s.example", |_| ()),
            "github.community"
        );
        assert_eq!(n, 1);
    }
}
