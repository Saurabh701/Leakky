//! `leakky decoys`: plant fake secrets that only the user knows are fake.
//!
//! Nothing on the Mac has a reason to open one, so a program that does is
//! looking through the user's files (LK-DECOY-001, see `lk_engine`).
//!
//! Two processes, because root must never create or delete files in a folder
//! a normal user controls: that user's programs could swap the folder for a
//! link and have root write somewhere else.
//! - The command itself runs as root. It keeps the list (`decoys.json`, 0600,
//!   in Leakky's root-only data folder) and never touches the home folder.
//! - A helper (`leakky decoys helper`) gives up root for good before it reads
//!   its orders, then creates or deletes the one file as the user. It answers
//!   with an exit code only: root shouldn't trust text from it.
//!
//! Leakky's code is public, so there is no list of decoy names in it. The
//! suggested ones are random and look ordinary, and the user can pick their
//! own.

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use lk_sensors::secure;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::macos::fs::FileTimesExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LIST: &str = "decoys.json";
const LOCK: &str = "decoys.lock";
const MAX_DECOYS: usize = 50;
/// Largest list or order that is read. Real ones are a few KB per decoy.
const MAX_INPUT: u64 = 1 << 20;

/// Beginnings and endings of names that tools look for in hidden folders such
/// as `.ssh`. A decoy with one could break the tool, and the tool would set it
/// off.
const TOOL_PREFIXES: &[&str] = &[
    "id_",
    "id-",
    "identity",
    "config",
    "known_hosts",
    "authorized_",
    "allowed_signers",
    "revoked",
    "environment",
    "agent",
    "control",
    "google_compute_",
    "credentials",
    "cli",
    "sso",
    "models",
    "amazonq",
];
const TOOL_SUFFIXES: &[&str] = &[".pub", ".conf", ".cfg", ".sock", ".lock"];
const TOOL_NAMES: &[&str] = &["rc", "environment", "moduli"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A private key for logging in to servers
    SshKey,
    /// A cloud account's access key
    CloudLogin,
    /// A text file of passwords
    Passwords,
    /// A project's file of service keys
    ApiKeys,
    /// Notes about an online bank account
    BankDetails,
    /// Codes for getting back in to an account
    RecoveryCodes,
    /// The secret words of a crypto wallet
    WalletBackup,
}

impl Kind {
    fn words(self) -> &'static str {
        match self {
            Kind::SshKey => "SSH key",
            Kind::CloudLogin => "cloud login",
            Kind::Passwords => "password list",
            Kind::ApiKeys => "file of API keys",
            Kind::BankDetails => "note of bank details",
            Kind::RecoveryCodes => "list of recovery codes",
            Kind::WalletBackup => "crypto wallet backup",
        }
    }

    /// Where Leakky puts one if the user doesn't choose: the first of these,
    /// in the home folder ("" is the home folder itself), that will do.
    fn folders(self) -> &'static [&'static str] {
        match self {
            Kind::SshKey => &[".ssh", ".aws", "Documents", "Downloads", ""],
            Kind::CloudLogin => &[".aws", ".ssh", "Documents", "Downloads", ""],
            Kind::Passwords
            | Kind::ApiKeys
            | Kind::BankDetails
            | Kind::RecoveryCodes
            | Kind::WalletBackup => &["Documents", "Desktop", "Downloads", ""],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Decoy {
    path: String,
    kind: Kind,
    /// Exactly what was written. Only a file that still has it is deleted.
    contents: String,
    planted_at: i64,
    uid: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    v: u32,
    decoys: Vec<Decoy>,
}

impl List {
    /// The list in `dir`; empty if there is none. A damaged one is an error,
    /// so that it's never replaced by an empty one.
    fn load(dir: &Path) -> Result<Self> {
        let p = dir.join(LIST);
        let f = match secure::open_regular(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            f => f.with_context(|| format!("opening {}", p.display()))?,
        };
        let mut text = String::new();
        f.take(MAX_INPUT).read_to_string(&mut text)?;
        // The parser's message could quote the file, which goes to the log.
        serde_json::from_str(&text)
            .ok()
            .with_context(|| format!("{} is damaged", p.display()))
    }

    fn save(&self, dir: &Path) -> Result<()> {
        let list = List {
            v: 1,
            decoys: self.decoys.clone(),
        };
        let text = serde_json::to_string_pretty(&list)?;
        secure::write_private(&dir.join(LIST), text.as_bytes()).context("saving the list of decoys")
    }
}

/// The paths on the list in `dir`, for `leakky export` to hide.
pub fn paths(dir: &Path) -> Result<Vec<String>> {
    Ok(List::load(dir)?
        .decoys
        .into_iter()
        .map(|d| d.path)
        .collect())
}

/// Tells the running daemon when the list changed.
pub struct Watcher {
    dir: PathBuf,
    /// (inode, size, time) of the list last read; saving always makes a new file.
    seen: Option<Option<(u64, u64, i64, i64)>>,
}

impl Watcher {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            seen: None,
        }
    }

    /// The decoys' paths, if the list changed since the last call.
    pub fn changed(&mut self) -> Option<Result<Vec<String>>> {
        let now = std::fs::symlink_metadata(self.dir.join(LIST))
            .ok()
            .map(|m| (m.ino(), m.len(), m.mtime(), m.mtime_nsec()));
        if self.seen == Some(now) {
            return None;
        }
        self.seen = Some(now);
        Some(paths(&self.dir))
    }
}

// ---------------------------------------------------------------------------
// The helper: runs as the user
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
enum Order {
    Plant {
        home: PathBuf,
        folder: String,
        name: String,
        contents: String,
        dates: Dates,
    },
    Remove {
        path: PathBuf,
        contents: String,
    },
}

/// A file's dates, in nanoseconds since 1970. A brand-new key among old ones
/// stands out, and so do dates that are all the same or on a whole second,
/// which real files hardly ever have. macOS also notes when a file last
/// changed in any way; no program can set that one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dates {
    created: u64,
    modified: u64,
    opened: u64,
}

impl Dates {
    /// Edited 1 to 13 months ago, made up to 2 months before, read since.
    fn random(r: &mut Random) -> Result<Self> {
        const S: usize = 1_000_000_000;
        const DAY: usize = 86_400 * S;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
        let age = 30 * DAY + r.below(365 * DAY)?;
        let modified = now.saturating_sub(age as u64);
        Ok(Self {
            created: modified.saturating_sub((40 * S + r.below(60 * DAY)?) as u64),
            modified,
            opened: modified + (S + r.below(age - DAY)?) as u64,
        })
    }

    fn times(self) -> std::fs::FileTimes {
        let at = |ns| UNIX_EPOCH + Duration::from_nanos(ns);
        std::fs::FileTimes::new()
            .set_created(at(self.created))
            .set_modified(at(self.modified))
            .set_accessed(at(self.opened))
    }
}

/// The helper's answer, as its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Done = 0,
    Failed = 1,
    /// The folder doesn't exist.
    NoFolder = 10,
    /// The folder is a link, someone else's, or the system's.
    BadFolder = 11,
    /// Something already has that name.
    Taken = 12,
    /// The decoy isn't there any more.
    Gone = 13,
    /// The file there isn't the decoy as it was planted.
    Changed = 14,
    /// The folder is copied to the cloud, so to other devices.
    Synced = 15,
    /// The folder is in a git project, so the file could be published.
    Project = 16,
}

impl Answer {
    fn from_code(c: Option<i32>) -> Self {
        [
            Self::Done,
            Self::NoFolder,
            Self::BadFolder,
            Self::Taken,
            Self::Gone,
            Self::Changed,
            Self::Synced,
            Self::Project,
        ]
        .into_iter()
        .find(|a| Some(*a as i32) == c)
        .unwrap_or(Self::Failed)
    }
}

/// `leakky decoys helper`: carry out one order from stdin as the user.
pub fn run_helper(drop_to: Option<(u32, u32)>) -> u8 {
    if lk_sensors::is_root() {
        let dropped = drop_to.map(|(uid, gid)| lk_sensors::drop_privileges(uid, gid));
        if !matches!(dropped, Some(Ok(()))) || lk_sensors::is_root() {
            eprintln!("error: not touching any files as root");
            return Answer::Failed as u8;
        }
    }
    let mut text = String::new();
    let order = std::io::stdin()
        .take(MAX_INPUT)
        .read_to_string(&mut text)
        .ok()
        .and_then(|_| serde_json::from_str(&text).ok());
    match order {
        Some(o) => carry_out(&o) as u8,
        None => Answer::Failed as u8,
    }
}

fn carry_out(o: &Order) -> Answer {
    match o {
        Order::Plant {
            home,
            folder,
            name,
            contents,
            dates,
        } => plant(home, folder, name, contents, *dates),
        Order::Remove { path, contents } => remove_unchanged(path, contents),
    }
}

fn folder_path(home: &Path, folder: &str) -> PathBuf {
    match folder {
        "" => home.to_owned(), // no "/" at the end
        f => home.join(f),
    }
}

/// A folder of this user's, with no link anywhere on the way to it: events
/// name files by the full path without links.
fn own_real_folder(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == lk_sensors::euid())
        && std::fs::canonicalize(dir).is_ok_and(|p| p == dir)
}

/// Is this folder itself one that's copied to the cloud? macOS marks those,
/// and marks them again as "detached" once that's switched off.
fn marked_synced(xattrs: &[String]) -> bool {
    let has = |s: &str| xattrs.iter().any(|x| x.starts_with(s));
    (has("com.apple.file-provider-domain-id") || has("com.apple.icloud.desktop"))
        && !has("com.apple.fileprovider.detached")
        || has("com.dropbox.")
}

/// May a decoy go in `folder` (inside `home`; "" is `home` itself)? Not in a
/// project, where it could be committed, nor where it's copied elsewhere.
fn check_folder(home: &Path, folder: &str) -> Answer {
    let plain = folder.len() <= 512
        && !folder.chars().any(char::is_control)
        && (folder.is_empty() || folder.split('/').all(|p| !matches!(p, "" | "." | "..")));
    let top = folder.split('/').next().unwrap_or("").to_lowercase();
    // Apps' own data: they'd trip over a stray file.
    if !plain || top == "library" || top == ".trash" {
        return Answer::BadFolder;
    }
    let dir = folder_path(home, folder);
    if std::fs::symlink_metadata(&dir).is_err() {
        return Answer::NoFolder;
    }
    if !own_real_folder(&dir) {
        return Answer::BadFolder;
    }
    let cloud = |d: &Path| {
        let name = d.file_name().unwrap_or_default().to_string_lossy();
        [
            "Dropbox",
            "OneDrive",
            "Google Drive",
            "Mobile Documents",
            "CloudStorage",
        ]
        .iter()
        .any(|c| name.starts_with(c))
            || marked_synced(&secure::xattr_names(d))
    };
    if dir.ancestors().any(cloud) {
        return Answer::Synced;
    }
    if dir
        .ancestors()
        .any(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())
    {
        return Answer::Project;
    }
    Answer::Done
}

fn plant(home: &Path, folder: &str, name: &str, contents: &str, dates: Dates) -> Answer {
    if check_name(name, folder).is_err() {
        return Answer::Failed;
    }
    match check_folder(home, folder) {
        Answer::Done => {}
        a => return a,
    }
    let path = home.join(folder).join(name);
    // Fails if anything has that name: a file, a folder, a pipe or a link.
    let mut f = match secure::create_only(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Answer::Taken,
        Err(_) => return Answer::Failed,
    };
    let written = f
        .write_all(contents.as_bytes())
        .and_then(|()| f.set_times(dates.times()));
    if written.is_err() {
        let _ = std::fs::remove_file(&path);
        return Answer::Failed;
    }
    Answer::Done
}

/// Delete `path` only if it's still exactly the file that was planted.
fn remove_unchanged(path: &Path, contents: &str) -> Answer {
    let Some(dir) = path.parent() else {
        return Answer::Failed;
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Answer::Gone,
        Err(_) => return Answer::Failed,
        Ok(_) if own_real_folder(dir) => {}
        // The folder was replaced: whatever is there now isn't ours.
        Ok(_) => return Answer::Changed,
    }
    let Ok(f) = secure::open_regular(path) else {
        return Answer::Changed;
    };
    let mut now = vec![];
    // One byte more than expected is enough to see that it grew.
    if (&f)
        .take(contents.len() as u64 + 1)
        .read_to_end(&mut now)
        .is_err()
    {
        return Answer::Failed;
    }
    let same_file = match (f.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    };
    if now != contents.as_bytes() || !same_file {
        return Answer::Changed;
    }
    match std::fs::remove_file(path) {
        Ok(()) => Answer::Done,
        Err(_) => Answer::Failed,
    }
}

// ---------------------------------------------------------------------------
// Names and contents
// ---------------------------------------------------------------------------

/// Is `name` fine for a decoy in `folder`?
fn check_name(name: &str, folder: &str) -> Result<()> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "._- ".contains(c);
    if name.is_empty() || name.len() > 64 || !name.chars().all(ok) || name.trim() != name {
        bail!(
            "use 1 to 64 plain letters, digits, spaces, dots, dashes and underscores for the name"
        );
    }
    if name.starts_with(['.', '-']) {
        bail!("the name can't start with a dot or a dash");
    }
    let n = name.to_ascii_lowercase();
    let hidden = folder.split('/').any(|p| p.starts_with('.'));
    if !hidden {
        return Ok(());
    }
    if TOOL_PREFIXES.iter().any(|p| n.starts_with(p))
        || TOOL_SUFFIXES.iter().any(|s| n.ends_with(s))
        || TOOL_NAMES.contains(&n.as_str())
    {
        bail!("a tool on your Mac could look for that name, which would set the decoy off or break the tool. Pick another");
    }
    Ok(())
}

/// Random bytes from the system.
struct Random(std::fs::File);

impl Random {
    fn new() -> Result<Self> {
        Ok(Self(std::fs::File::open("/dev/urandom")?))
    }
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut b = vec![0; n];
        self.0.read_exact(&mut b)?;
        Ok(b)
    }
    /// 0 up to but not including `n`.
    fn below(&mut self, n: usize) -> Result<usize> {
        let mut b = [0; 8];
        self.0.read_exact(&mut b)?;
        Ok((u64::from_le_bytes(b) % n as u64) as usize)
    }
    fn pick<'a>(&mut self, from: &[&'a str]) -> Result<&'a str> {
        Ok(from[self.below(from.len())?])
    }
    fn text(&mut self, alphabet: &str, n: usize) -> Result<String> {
        let a = alphabet.as_bytes();
        (0..n)
            .map(|_| Ok(a[self.below(a.len())?] as char))
            .collect()
    }
}

/// An ordinary-looking file name for `kind`.
fn random_name(kind: Kind, r: &mut Random) -> Result<String> {
    const FIRST: &[&str] = &[
        "old", "work", "home", "backup", "prod", "staging", "test", "main", "client", "office",
        "legacy", "temp", "new", "personal", "shared", "team", "root", "admin", "deploy", "dev",
    ];
    const SERVER: &[&str] = &[
        "server", "vps", "nas", "db", "web", "host", "mail", "box", "gateway", "router", "pi",
        "build", "ftp", "proxy", "bastion", "vpn", "login", "store",
    ];
    const CLOUD: &[&str] = &[
        "aws", "keys", "access", "account", "billing", "s3", "iam", "root", "bucket", "cloud",
        "backup", "user", "ops", "export",
    ];
    const LIST: &[&str] = &[
        "passwords",
        "logins",
        "accounts",
        "pw",
        "pass",
        "notes",
        "codes",
        "access",
        "wifi",
        "secrets",
        "pins",
    ];
    let (second, endings): (&[&str], &[&str]) = match kind {
        Kind::SshKey => (SERVER, &["", ".pem", ".key", "_key", "_rsa", "_ed25519"]),
        Kind::CloudLogin => (CLOUD, &["", ".csv", ".txt", ".ini", ".bak"]),
        Kind::Passwords => (LIST, &[".txt", ".txt", ".md", ".csv", ""]),
        Kind::ApiKeys => (
            &[
                "api-keys", "tokens", "keys", "env", "secrets", "app", "backend", "server",
            ],
            &[".env", ".env", ".txt"],
        ),
        Kind::BankDetails => (
            &[
                "bank",
                "banking",
                "bank-login",
                "savings",
                "cards",
                "accounts",
                "money",
            ],
            &[".txt", ".txt", ".md"],
        ),
        Kind::RecoveryCodes => (
            &[
                "recovery-codes",
                "backup-codes",
                "2fa",
                "codes",
                "recovery",
                "login-codes",
            ],
            &[".txt", ".txt", ".md"],
        ),
        Kind::WalletBackup => (
            &[
                "wallet",
                "seed",
                "seed-phrase",
                "ledger",
                "btc",
                "eth",
                "crypto",
                "coins",
            ],
            &[".txt", ".txt", ".md", ".bak"],
        ),
    };
    loop {
        let sep = r.pick(&["-", "_", ""])?;
        let mut n = match r.below(4)? {
            0 => r.pick(second)?.to_owned(),
            1 => format!("{}{sep}{}", r.pick(second)?, r.pick(FIRST)?),
            _ => format!("{}{sep}{}", r.pick(FIRST)?, r.pick(second)?),
        };
        match r.below(4)? {
            0 => n += &format!("{sep}{}", 2016 + r.below(9)?),
            1 => n += &format!("{sep}{}", 2 + r.below(8)?),
            _ => {}
        }
        n += r.pick(endings)?;
        // Short, bare names ("db") are the ones other tools may use.
        if n.len() >= 6 && check_name(&n, ".ssh").is_ok() {
            return Ok(n);
        }
    }
}

/// Contents that look real and work nowhere: all of it is random.
fn random_contents(kind: Kind, r: &mut Random) -> Result<String> {
    const LETTERS: &str = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    Ok(match kind {
        Kind::SshKey => ssh_key(r)?,
        Kind::CloudLogin => {
            let id = r.text("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)?;
            let secret = r.text(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                40,
            )?;
            let region = r.pick(&["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"])?;
            format!(
                "[default]\naws_access_key_id = AKIA{id}\naws_secret_access_key = {secret}\nregion = {region}\n"
            )
        }
        Kind::Passwords => {
            let mut out = String::new();
            let mut left = vec![
                "router",
                "email",
                "bank",
                "nas admin",
                "wifi",
                "work vpn",
                "hosting",
                "insurance",
                "photos",
                "laptop",
            ];
            for _ in 0..5 + r.below(4)? {
                let what = left.swap_remove(r.below(left.len())?);
                let len = 10 + r.below(5)?;
                out += &format!(
                    "{what}: {}{}\n",
                    r.text(LETTERS, len)?,
                    r.pick(&["", "!", "#", "$"])?
                );
            }
            out
        }
        Kind::ApiKeys => {
            const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            format!(
                "OPENAI_API_KEY=sk-proj-{}\nSTRIPE_SECRET_KEY={}_live_{}\nDB_USER={}\nDB_PASSWORD={}\n",
                r.text(ALNUM, 48)?,
                "sk",
                r.text(ALNUM, 24)?,
                r.pick(&["admin", "app", "prod", "root"])?,
                r.text(LETTERS, 18)?,
            )
        }
        Kind::BankDetails => format!(
            "online banking\nuser: {}\npassword: {}{}\nphone pin: {}\ncard pin: {}\n",
            r.text("0123456789", 9)?,
            r.text(LETTERS, 11)?,
            r.pick(&["!", "#", "$", ""])?,
            r.text("0123456789", 6)?,
            r.text("0123456789", 4)?,
        ),
        Kind::RecoveryCodes => {
            let mut out = format!(
                "{} recovery codes\n\n",
                r.pick(&["google", "github", "email", "apple", "paypal"])?
            );
            for _ in 0..8 + r.below(3)? {
                const C: &str = "abcdefghjkmnpqrstuvwxyz23456789";
                out += &format!("{}-{}\n", r.text(C, 5)?, r.text(C, 5)?);
            }
            out
        }
        Kind::WalletBackup => {
            // From the list real wallets use, so it looks like one.
            const WORDS: &[&str] = &[
                "abandon", "anchor", "apple", "basket", "breeze", "bridge", "cabin", "candy",
                "carbon", "castle", "cherry", "circle", "clever", "cloud", "copper", "cradle",
                "dolphin", "dragon", "eagle", "elder", "ember", "fabric", "falcon", "fossil",
                "galaxy", "garden", "ginger", "glory", "hammer", "harbor", "hollow", "island",
                "jacket", "jungle", "kitten", "ladder", "lemon", "magnet", "maple", "meadow",
                "mirror", "nature", "noble", "ocean", "olive", "orbit", "paddle", "pepper",
                "planet", "pumpkin", "quantum", "rabbit", "ribbon", "river", "saddle", "salmon",
                "silver", "spider", "tiger", "timber", "tunnel", "velvet", "violin", "window",
            ];
            let mut words = vec![];
            for _ in 0..[12, 24][r.below(2)?] {
                words.push(r.pick(WORDS)?);
            }
            format!("{}\n", words.join(" "))
        }
    })
}

/// A passphrase-protected SSH key as `ssh-keygen` writes it. The protected
/// part is random bytes, so no passphrase opens it, and nobody can tell that
/// from a passphrase they don't know.
fn ssh_key(r: &mut Random) -> Result<String> {
    fn field(out: &mut Vec<u8>, b: &[u8]) {
        out.extend((b.len() as u32).to_be_bytes());
        out.extend(b);
    }
    let mut public = vec![];
    field(&mut public, b"ssh-ed25519");
    field(&mut public, &r.bytes(32)?);
    let mut kdf = vec![];
    field(&mut kdf, &r.bytes(16)?);
    kdf.extend(16u32.to_be_bytes());
    let mut key = b"openssh-key-v1\0".to_vec();
    field(&mut key, b"aes256-ctr");
    field(&mut key, b"bcrypt");
    field(&mut key, &kdf);
    key.extend(1u32.to_be_bytes());
    field(&mut key, &public);
    let len = 144 + 16 * r.below(2)?;
    field(&mut key, &r.bytes(len)?);
    let text = base64(&key);
    let lines: Vec<&str> = (0..text.len())
        .step_by(70)
        .map(|i| &text[i..text.len().min(i + 70)])
        .collect();
    Ok(format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        lines.join("\n")
    ))
}

fn base64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The commands: run as root
// ---------------------------------------------------------------------------

/// The person decoys are for.
struct Owner {
    uid: u32,
    home: PathBuf,
}

/// gid and home folder of `uid`.
fn account(uid: u32) -> Result<(u32, PathBuf)> {
    let out = Command::new("/usr/bin/id")
        .args(["-P", &uid.to_string()])
        .output()?;
    // name:password:uid:gid:class:change:expire:full name:home:shell
    let text = String::from_utf8_lossy(&out.stdout);
    let f: Vec<&str> = text.trim().split(':').collect();
    let gid = f.get(3).and_then(|g| g.parse().ok());
    let home = f.get(8).filter(|h| h.starts_with("/Users/"));
    match (gid, home) {
        (Some(g), Some(h)) if out.status.success() && f[2] == uid.to_string() => {
            Ok((g, PathBuf::from(h)))
        }
        _ => bail!("can't find the account with id {uid} or its home folder"),
    }
}

/// `folder` as the user gave it (`~/x`, `x` or the whole path) → its path
/// inside `home`; "" for the home folder itself.
fn inside_home(home: &Path, folder: &str) -> Result<String> {
    let f = folder.trim().trim_end_matches('/');
    let f = match f.strip_prefix('~') {
        Some(rest) => rest.trim_start_matches('/'),
        None if folder.trim().starts_with('/') => Path::new(f)
            .strip_prefix(home)
            .ok()
            .and_then(Path::to_str)
            .context("choose a folder inside your home folder")?,
        None => f,
    };
    Ok(if f == "." { "" } else { f }.to_owned())
}

/// Who ran `sudo`, else who is at the screen.
fn owner() -> Result<Owner> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|u| u.parse().ok())
        .filter(|u| *u >= 501)
        .or_else(lk_sensors::console_uid)
        .context("can't tell whose home folder to use: run this with sudo from your own account")?;
    Ok(Owner {
        uid,
        home: account(uid)?.1,
    })
}

/// Have the helper carry out `o` as `uid`.
fn ask_helper(uid: u32, o: &Order) -> Result<Answer> {
    let (gid, _) = account(uid)?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["decoys", "helper"])
        .args(["--uid", &uid.to_string(), "--gid", &gid.to_string()])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .context("starting the helper")?;
    let sent = child
        .stdin
        .take()
        .context("no stdin")?
        .write_all(&serde_json::to_vec(o)?);
    let status = child.wait()?;
    sent?;
    Ok(Answer::from_code(status.code()))
}

struct Commands<'a> {
    /// Leakky's data folder.
    dir: &'a Path,
    ask: &'a dyn Fn(u32, &Order) -> Result<Answer>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Removal {
    deleted: usize,
    /// Changed since: no longer watched, but left where they are.
    left: Vec<String>,
    /// Couldn't be deleted: still watched.
    failed: Vec<String>,
}

impl Commands<'_> {
    /// One command at a time, or two could each save a list without the
    /// other's decoy.
    fn lock(&self) -> Result<std::fs::File> {
        // Root-only: the dashboard's account can enter this folder, and one
        // that can open the file could hold the lock forever.
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.dir.join(LOCK))?;
        f.lock()?;
        Ok(f)
    }

    /// `folder`: inside the home folder; None lets Leakky pick.
    fn add(
        &self,
        who: &Owner,
        kind: Kind,
        folder: Option<&str>,
        given: Option<&str>,
    ) -> Result<String> {
        let chosen = folder.map(|f| inside_home(&who.home, f)).transpose()?;
        if let Some(n) = given {
            check_name(n, chosen.as_deref().unwrap_or(""))?;
        }
        let _lock = self.lock()?;
        let mut list = List::load(self.dir)?;
        if list.decoys.len() >= MAX_DECOYS {
            bail!("you already have {MAX_DECOYS} decoys: remove one first");
        }
        let mut r = Random::new()?;
        let contents = random_contents(kind, &mut r)?;
        let dates = Dates::random(&mut r)?;
        let candidates = match &chosen {
            Some(f) => vec![f.as_str()],
            None => kind.folders().to_vec(),
        };
        let mut why = None;
        'folder: for folder in candidates {
            if let Some(Err(e)) = given.map(|n| check_name(n, folder)) {
                why = Some(e.to_string());
                continue;
            }
            let shown = match folder {
                "" => "your home folder".to_owned(),
                f => format!("~/{f}"),
            };
            for _ in 0..10 {
                let name = match given {
                    Some(n) => n.to_owned(),
                    None => random_name(kind, &mut r)?,
                };
                let answer = (self.ask)(
                    who.uid,
                    &Order::Plant {
                        home: who.home.clone(),
                        folder: folder.to_owned(),
                        name: name.clone(),
                        contents: contents.clone(),
                        dates,
                    },
                )?;
                match answer {
                    Answer::Done => {}
                    Answer::Taken if given.is_none() => continue,
                    no => {
                        let e = match no {
                            Answer::Taken => format!("something with that name is already in {shown}"),
                            Answer::NoFolder => format!("there's no folder {shown}"),
                            Answer::Synced => format!("{shown} is copied to the cloud, so the decoy would also appear on your other devices, where Leakky can't watch it. Choose another folder, such as Downloads"),
                            Answer::Project => format!("{shown} is in a git project, so the decoy could be published with it. Choose another folder"),
                            Answer::BadFolder => format!("{shown} is a link, or belongs to macOS or someone else. If you typed it, check the spelling, capitals too"),
                            _ => format!("couldn't create a file in {shown}"),
                        };
                        // The one that says most: not a missing folder.
                        if why.is_none() || no != Answer::NoFolder {
                            why = Some(e);
                        }
                        continue 'folder;
                    }
                }
                let path = folder_path(&who.home, folder).join(&name);
                let d = Decoy {
                    path: path.to_string_lossy().into_owned(),
                    kind,
                    contents: contents.clone(),
                    planted_at: lk_sensors::now_ms(),
                    uid: who.uid,
                };
                let shown = d.path.clone();
                list.decoys.push(d);
                if let Err(e) = list.save(self.dir) {
                    // Unlisted, it would be a stray file nobody is told about.
                    let _ = (self.ask)(who.uid, &Order::Remove { path, contents });
                    return Err(e);
                }
                return Ok(shown);
            }
            why = Some(format!("couldn't find a free name in {shown}"));
        }
        bail!(
            "{}. Nothing was created",
            why.as_deref().unwrap_or("no folder will do")
        );
    }

    /// Remove the decoys with these numbers (as `list` shows them), or all.
    fn remove(&self, which: Option<&[usize]>) -> Result<Removal> {
        let _lock = self.lock()?;
        let mut list = List::load(self.dir)?;
        let count = list.decoys.len();
        if let Some(n) = which.and_then(|w| w.iter().find(|n| **n == 0 || **n > count)) {
            bail!("there is no decoy number {n}: see `sudo leakky decoys list`");
        }
        let mut out = Removal::default();
        let mut keep = vec![];
        for (i, d) in list.decoys.drain(..).enumerate() {
            if which.is_some_and(|w| !w.contains(&(i + 1))) {
                keep.push(d);
                continue;
            }
            let order = Order::Remove {
                path: PathBuf::from(&d.path),
                contents: d.contents.clone(),
            };
            match (self.ask)(d.uid, &order) {
                Ok(Answer::Done) | Ok(Answer::Gone) => out.deleted += 1,
                Ok(Answer::Changed) => out.left.push(d.path),
                _ => {
                    out.failed.push(d.path.clone());
                    keep.push(d);
                }
            }
        }
        list.decoys = keep;
        list.save(self.dir)?;
        Ok(out)
    }
}

fn day(ms: i64) -> String {
    let secs = (ms / 1000).to_string();
    let out = Command::new("/bin/date")
        .args(["-r", &secs, "+%Y-%m-%d"])
        .output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

pub enum Request {
    Add {
        kind: Kind,
        folder: Option<String>,
        choose_name: bool,
    },
    List,
    Remove {
        numbers: Vec<usize>,
        all: bool,
    },
}

/// `sudo leakky decoys add | list | remove`.
pub fn run(db: &Path, req: Request) -> Result<bool> {
    if !lk_sensors::is_root() {
        bail!("only you should know where your decoys are, so the list needs your password: put `sudo` in front");
    }
    let dir = db.parent().unwrap_or(Path::new("/"));
    if !dir.is_dir() {
        if matches!(req, Request::Remove { all: true, .. }) {
            return Ok(true);
        }
        bail!("Leakky hasn't run on this Mac yet: install or start it first");
    }
    if let Err(e) = secure::check_trusted(dir) {
        bail!("not safe to keep the list there: {e}");
    }
    let c = Commands {
        dir,
        ask: &ask_helper,
    };
    match req {
        Request::Add {
            kind,
            folder,
            choose_name,
        } => {
            let mut name = None;
            if choose_name {
                // Asked for here: an argument would stay in the shell's
                // history, and other programs can see it while this runs.
                eprint!("File name (keep it to yourself): ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                name = Some(line.trim().to_owned());
            }
            let path = c.add(&owner()?, kind, folder.as_deref(), name.as_deref())?;
            println!("Planted a fake {}:\n\n  {path}\n", kind.words());
            println!("Nothing in it works. If Leakky is running, it starts watching the file within 10 seconds");
            println!("and alerts you when a program opens it. Remember which file it is: only you and Leakky know.");
            Ok(true)
        }
        Request::List => {
            let list = List::load(dir)?;
            if list.decoys.is_empty() {
                println!("No decoys. Plant one with: sudo leakky decoys add");
            }
            for (i, d) in list.decoys.iter().enumerate() {
                let gone = std::fs::symlink_metadata(&d.path).is_err();
                println!(
                    "{:>3}  {}  ({}, planted {}{})",
                    i + 1,
                    d.path,
                    d.kind.words(),
                    day(d.planted_at),
                    if gone { ", no longer there" } else { "" }
                );
            }
            Ok(true)
        }
        Request::Remove { numbers, all } => {
            let r = c.remove((!all).then_some(&numbers))?;
            if r.deleted > 0 {
                println!("Removed {} decoy(s).", r.deleted);
            }
            for p in &r.left {
                println!("Changed since it was planted, so it wasn't deleted (Leakky no longer watches it): {p}");
            }
            for p in &r.failed {
                eprintln!("Couldn't remove this decoy. It's a fake file, safe to delete: {p}");
            }
            Ok(r.failed.is_empty())
        }
    }
}

/// What the Decoys page can ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    List,
    Add {
        kind: Kind,
        /// In the home folder. None: pick one.
        folder: Option<String>,
        /// None: make one up.
        name: Option<String>,
    },
    /// By path, not number: the list may have changed since it was shown.
    Remove {
        path: String,
    },
    /// Plant a new one of the same kind, then remove this one.
    Replace {
        path: String,
    },
}

/// The root daemon's answer to the Decoys page: the list afterwards, and
/// whether a changed file was left where it is. Whether the user signed in
/// recently has been checked by then. Blocks: runs the helper.
pub fn answer(dir: &Path, ask: &Ask) -> Result<serde_json::Value> {
    if let Err(e) = secure::check_trusted(dir) {
        bail!("not safe to keep the list there: {e}");
    }
    let c = Commands {
        dir,
        ask: &ask_helper,
    };
    c.answer(ask, &|uid| match uid {
        None => owner(),
        Some(uid) => Ok(Owner {
            uid,
            home: account(uid)?.1,
        }),
    })
}

impl Commands<'_> {
    /// `owner`: of that account, or of whoever is asking.
    fn answer(
        &self,
        ask: &Ask,
        owner: &dyn Fn(Option<u32>) -> Result<Owner>,
    ) -> Result<serde_json::Value> {
        let mut left = false;
        let mut added = None;
        match ask {
            Ask::List => {}
            Ask::Add { kind, folder, name } => {
                let who = owner(None)?;
                added = Some(self.add(&who, *kind, folder.as_deref(), name.as_deref())?);
            }
            Ask::Remove { path } => left = self.remove_path(path)?,
            Ask::Replace { path } => {
                let list = List::load(self.dir)?;
                let Some(old) = list.decoys.iter().find(|d| d.path == *path) else {
                    bail!("that decoy isn't on the list any more");
                };
                // For whoever the old one was for, and before it goes, so
                // that a failure never leaves the user with none.
                let who = owner(Some(old.uid))?;
                let dir = Path::new(path).parent().and_then(Path::to_str);
                added = Some(self.add(&who, old.kind, dir, None)?);
                left = self.remove_path(path)?;
            }
        }
        let decoys: Vec<_> = List::load(self.dir)?
            .decoys
            .iter()
            .map(|d| {
                serde_json::json!({
                    "path": d.path,
                    "kind": d.kind,
                    "planted_at": d.planted_at,
                    "gone": std::fs::symlink_metadata(&d.path).is_err(),
                })
            })
            .collect();
        Ok(serde_json::json!({"decoys": decoys, "added": added, "left": left}))
    }

    /// True if the file was changed since, so it was left where it is.
    fn remove_path(&self, path: &str) -> Result<bool> {
        let list = List::load(self.dir)?;
        let Some(i) = list.decoys.iter().position(|d| d.path == path) else {
            bail!("that decoy isn't on the list any more");
        };
        let r = self.remove(Some(&[i + 1]))?;
        if !r.failed.is_empty() {
            bail!("couldn't delete the file, so Leakky is still watching it");
        }
        Ok(!r.left.is_empty())
    }
}

/// A decoy's file name → what an export calls it.
pub fn export_names(paths: &[String]) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    paths
        .iter()
        .filter_map(|p| Path::new(p).file_name()?.to_str())
        .filter(|n| seen.insert(n.to_lowercase()))
        .enumerate()
        .map(|(i, n)| {
            let ext = Path::new(n)
                .extension()
                .map_or(String::new(), |e| format!(".{}", e.to_string_lossy()));
            (n.to_owned(), format!("decoy{}{ext}", i + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const DATES: Dates = Dates {
        created: 1,
        modified: 2,
        opened: 3,
    };

    /// A throwaway home folder with `~/.ssh`, and a Leakky data folder.
    struct Mac {
        root: PathBuf,
        home: PathBuf,
        data: PathBuf,
    }

    impl Mac {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("lk-decoy-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
            std::fs::create_dir_all(d.join("data")).unwrap();
            let root = std::fs::canonicalize(d).unwrap();
            Mac {
                home: root.join("home"),
                data: root.join("data"),
                root,
            }
        }
        fn owner(&self) -> Owner {
            Owner {
                uid: lk_sensors::euid(),
                home: self.home.clone(),
            }
        }
        fn commands(&self) -> Commands<'_> {
            Commands {
                dir: &self.data,
                ask: &|_, o| Ok(carry_out(o)),
            }
        }
        fn add(&self, kind: Kind, name: Option<&str>) -> Result<String> {
            self.commands().add(&self.owner(), kind, Some(".ssh"), name)
        }
        fn ssh(&self, name: &str) -> PathBuf {
            self.home.join(".ssh").join(name)
        }
        fn listed(&self) -> Vec<String> {
            paths(&self.data).unwrap()
        }
    }

    impl Drop for Mac {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    #[test]
    fn a_decoy_is_planted_listed_and_removed() {
        let m = Mac::new("life");
        let p = m.add(Kind::SshKey, None).unwrap();
        assert!(Path::new(&p).starts_with(m.home.join(".ssh")));
        let md = std::fs::symlink_metadata(&p).unwrap();
        assert!(md.is_file());
        assert_eq!(md.mode() & 0o777, 0o600);
        let age = SystemTime::now()
            .duration_since(md.modified().unwrap())
            .unwrap();
        assert!(age > Duration::from_secs(29 * 86_400), "{age:?}");
        assert!(age < Duration::from_secs(396 * 86_400), "{age:?}");
        // dates like a real file's: none the same, none on a whole second
        let (made, edited, read) = (
            md.created().unwrap(),
            md.modified().unwrap(),
            md.accessed().unwrap(),
        );
        assert!(made < edited && edited < read && read < SystemTime::now());
        for t in [made, edited] {
            assert_ne!(t.duration_since(UNIX_EPOCH).unwrap().subsec_micros(), 0);
        }
        assert_eq!(m.listed(), [p.as_str()]);
        let list = std::fs::symlink_metadata(m.data.join(LIST)).unwrap();
        assert_eq!(list.permissions().mode() & 0o777, 0o600);

        let second = m.add(Kind::Passwords, Some("old-notes.txt")).unwrap();
        let err = m.commands().remove(Some(&[3])).unwrap_err();
        assert!(err.to_string().contains("number 3"));
        assert_eq!(m.commands().remove(Some(&[1])).unwrap().deleted, 1);
        assert!(!Path::new(&p).exists());
        assert_eq!(m.listed(), [second.as_str()]);
        // one that's already gone counts as removed
        std::fs::remove_file(&second).unwrap();
        assert_eq!(m.commands().remove(None).unwrap().deleted, 1);
        assert!(m.listed().is_empty());
    }

    #[test]
    fn the_page_can_add_replace_and_remove() {
        let m = Mac::new("page");
        let c = m.commands();
        let ask = |a: Ask| c.answer(&a, &|_| Ok(m.owner()));
        let shown = |v: &serde_json::Value| -> Vec<String> {
            let d = v["decoys"].as_array().unwrap();
            d.iter()
                .map(|d| d["path"].as_str().unwrap().into())
                .collect()
        };
        assert!(shown(&ask(Ask::List).unwrap()).is_empty());
        let v = ask(Ask::Add {
            kind: Kind::Passwords,
            folder: Some("~/.ssh/".into()),
            name: Some("old-notes.txt".into()),
        })
        .unwrap();
        let first = m.ssh("old-notes.txt").to_string_lossy().into_owned();
        assert_eq!(shown(&v), [first.as_str()]);
        assert_eq!(v["added"], first.as_str());
        assert_eq!(v["decoys"][0]["kind"], "passwords");
        assert!(!v.to_string().contains("contents"), "never sent to a page");
        let bad = Ask::Add {
            kind: Kind::SshKey,
            folder: None,
            name: Some("../x".into()),
        };
        assert!(ask(bad).is_err());

        let v = ask(Ask::Replace {
            path: first.clone(),
        })
        .unwrap();
        let second = shown(&v);
        assert_eq!(second.len(), 1);
        assert_ne!(second[0], first);
        assert_eq!(v["decoys"][0]["kind"], "passwords");
        assert!(!Path::new(&first).exists() && Path::new(&second[0]).exists());

        // only what's on the list can be removed
        std::fs::write(m.ssh("id_rsa"), "real").unwrap();
        let real = m.ssh("id_rsa").to_string_lossy().into_owned();
        for a in [
            Ask::Remove { path: real.clone() },
            Ask::Replace { path: real.clone() },
            Ask::Remove { path: first },
        ] {
            assert!(ask(a).is_err());
        }
        assert!(Path::new(&real).exists());

        std::fs::write(&second[0], "mine now").unwrap();
        let v = ask(Ask::Remove {
            path: second[0].clone(),
        })
        .unwrap();
        assert_eq!(v["left"], true);
        assert!(shown(&v).is_empty() && Path::new(&second[0]).exists());
    }

    #[test]
    fn nothing_that_exists_is_replaced_or_followed() {
        let m = Mac::new("taken");
        let victim = m.root.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        std::fs::write(m.ssh("a-file"), "mine").unwrap();
        std::fs::create_dir(m.ssh("a-folder")).unwrap();
        symlink(&victim, m.ssh("a-link")).unwrap();
        symlink(m.root.join("nowhere"), m.ssh("a-dead-link")).unwrap();
        let fifo = Command::new("/usr/bin/mkfifo")
            .arg(m.ssh("a-pipe"))
            .status()
            .unwrap();
        assert!(fifo.success());
        for n in ["a-file", "a-folder", "a-link", "a-dead-link", "a-pipe"] {
            let e = m.add(Kind::SshKey, Some(n)).unwrap_err().to_string();
            assert!(e.contains("already in"), "{n}: {e}");
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(std::fs::read_to_string(m.ssh("a-file")).unwrap(), "mine");
        assert!(!m.root.join("nowhere").exists());
        assert!(m.listed().is_empty());
    }

    #[test]
    fn only_a_real_private_folder_will_do() {
        // no folder: it isn't created
        let m = Mac::new("folder");
        let ssh = m.home.join(".ssh");
        std::fs::remove_dir(&ssh).unwrap();
        let why = |m: &Mac| m.add(Kind::SshKey, None).unwrap_err().to_string();
        assert!(why(&m).contains("no folder ~/.ssh"));
        assert!(!ssh.exists());
        // a link to another folder, as dotfile managers make
        std::fs::create_dir(m.root.join("elsewhere")).unwrap();
        symlink(m.root.join("elsewhere"), &ssh).unwrap();
        assert!(why(&m).contains("is a link"));
        assert_eq!(
            std::fs::read_dir(m.root.join("elsewhere")).unwrap().count(),
            0
        );
        // a file with the folder's name
        std::fs::remove_file(&ssh).unwrap();
        std::fs::write(&ssh, "").unwrap();
        assert!(m.add(Kind::SshKey, None).is_err());
        // the home folder is a git project
        std::fs::remove_file(&ssh).unwrap();
        std::fs::create_dir(&ssh).unwrap();
        std::fs::create_dir(m.home.join(".git")).unwrap();
        assert!(why(&m).contains("git project"));
        std::fs::remove_dir(m.home.join(".git")).unwrap();
        // synced by iCloud
        let cloud = m.root.join("Library/Mobile Documents/x");
        std::fs::create_dir_all(cloud.join(".ssh")).unwrap();
        assert_eq!(check_folder(&cloud, ".ssh"), Answer::Synced);
        // the system's, or outside the home folder
        std::fs::create_dir_all(m.home.join("Library/x")).unwrap();
        for f in [
            ".",
            "..",
            "../data",
            "/tmp",
            ".ssh/..",
            ".ssh/",
            "a//b",
            "Library",
            "library/x",
        ] {
            assert_eq!(check_folder(&m.home, f), Answer::BadFolder, "{f:?}");
        }
        assert_eq!(check_folder(&m.home, "Documents"), Answer::NoFolder);
        assert!(m.listed().is_empty());
        m.add(Kind::SshKey, None).unwrap();
    }

    #[test]
    fn a_decoy_can_go_anywhere_in_the_home_folder() {
        let m = Mac::new("anywhere");
        for f in ["Documents/My taxes", "Downloads", "Code/app/src"] {
            std::fs::create_dir_all(m.home.join(f)).unwrap();
        }
        std::fs::create_dir(m.home.join("Code/app/.git")).unwrap();
        let add = |kind, f: Option<&str>, n: Option<&str>| {
            let c = m.commands();
            c.add(&m.owner(), kind, f, n).map(PathBuf::from)
        };
        let whole = m.home.join("Documents/My taxes");
        for (given, dir) in [
            ("Documents/My taxes", &whole),
            ("~/Documents/My taxes/", &whole),
            (whole.to_str().unwrap(), &whole),
            ("~", &m.home),
        ] {
            let p = add(Kind::BankDetails, Some(given), None).unwrap();
            assert_eq!(p.parent(), Some(dir.as_path()), "{given}");
            assert!(p.exists());
        }
        // left to Leakky: Documents for papers, .ssh for keys
        let p = add(Kind::WalletBackup, None, None).unwrap();
        assert_eq!(p.parent(), Some(m.home.join("Documents").as_path()));
        let p = add(Kind::SshKey, None, None).unwrap();
        assert_eq!(p.parent(), Some(m.home.join(".ssh").as_path()));
        // a name a tool looks for in .ssh goes to the next folder instead
        let p = add(Kind::SshKey, None, Some("id_old")).unwrap();
        assert_eq!(p, m.home.join("Documents/id_old"));
        for (given, why) in [
            ("Code/app/src", "git project"),
            ("Nope", "no folder ~/Nope"),
            ("/tmp", "inside your home folder"),
            ("documents/my taxes", "capitals"),
            ("~/../x", "is a link, or"),
        ] {
            let e = add(Kind::Passwords, Some(given), None).unwrap_err();
            assert!(e.to_string().contains(why), "{given}: {e}");
        }
        let n = m.listed().len();
        assert_eq!(m.commands().remove(None).unwrap().deleted, n);
        assert_eq!(std::fs::read_dir(whole).unwrap().count(), 0);
    }

    #[test]
    fn folders_copied_to_the_cloud_are_told_apart() {
        let set = |x: &[&str]| marked_synced(&x.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(set(&["com.apple.file-provider-domain-id"]));
        assert!(set(&["com.dropbox.attrs"]));
        assert!(!set(&["com.apple.macl"]) && !set(&[]));
        // iCloud was on once: no longer copied
        assert!(!set(&[
            "com.apple.file-provider-domain-id",
            "com.apple.fileprovider.detached#B"
        ]));
        // for real, on a folder
        let m = Mac::new("cloud");
        std::fs::create_dir_all(m.home.join("Documents/x")).unwrap();
        assert_eq!(check_folder(&m.home, "Documents/x"), Answer::Done);
        let ok = Command::new("/usr/bin/xattr")
            .args(["-w", "com.apple.icloud.desktop", "1"])
            .arg(m.home.join("Documents"))
            .status()
            .unwrap();
        assert!(ok.success());
        assert_eq!(check_folder(&m.home, "Documents/x"), Answer::Synced);
        std::fs::create_dir(m.home.join("Dropbox")).unwrap();
        assert_eq!(check_folder(&m.home, "Dropbox"), Answer::Synced);
    }

    #[test]
    fn odd_and_tool_names_are_refused() {
        let long = "a".repeat(65);
        for n in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "/etc/x",
            ".hidden",
            "-rf",
            " a",
            "a ",
            "a\nb",
            "a\0b",
            "a\u{202e}b",
            "é",
            "a;b",
            "$HOME",
            "a*",
            &long,
        ] {
            assert!(check_name(n, "Documents").is_err(), "{n:?}");
            assert_eq!(
                plant(Path::new("/nonexistent"), ".ssh", n, "", DATES),
                Answer::Failed,
                "the helper checks too: {n:?}"
            );
        }
        for n in [
            "id_rsa",
            "ID_RSA",
            "id_ed25519_work",
            "config",
            "Config.old",
            "known_hosts",
            "authorized_keys",
            "credentials",
            "work.pub",
            "x.conf",
            "rc",
            "agent.sock",
        ] {
            assert!(check_name(n, ".ssh").is_err(), "{n:?}");
            assert!(
                check_name(n, "Documents").is_ok(),
                "no tool looks there: {n:?}"
            );
        }
        for n in ["old-server.pem", "nas_backup", "wifi 2019.txt"] {
            assert!(check_name(n, ".ssh").is_ok(), "{n:?}");
        }
    }

    #[test]
    fn a_changed_or_swapped_decoy_is_left_alone() {
        let m = Mac::new("changed");
        let add = |n: &str| PathBuf::from(m.add(Kind::SshKey, Some(n)).unwrap());
        let edited = add("edited-key");
        let longer = add("longer-key");
        let linked = add("linked-key");
        let piped = add("piped-key");
        std::fs::write(&edited, "my own notes").unwrap();
        let mut text = std::fs::read_to_string(&longer).unwrap();
        text.push('x');
        std::fs::write(&longer, text).unwrap();
        // a link to a file with the very same contents
        let copy = m.root.join("copy");
        std::fs::rename(&linked, &copy).unwrap();
        symlink(&copy, &linked).unwrap();
        std::fs::remove_file(&piped).unwrap();
        Command::new("/usr/bin/mkfifo")
            .arg(&piped)
            .status()
            .unwrap();

        let r = m.commands().remove(None).unwrap();
        assert_eq!((r.deleted, r.left.len(), r.failed.len()), (0, 4, 0));
        assert_eq!(std::fs::read_to_string(&edited).unwrap(), "my own notes");
        for p in [&longer, &linked, &piped, &copy] {
            assert!(std::fs::symlink_metadata(p).is_ok(), "{}", p.display());
        }
        assert!(m.listed().is_empty(), "no longer watched");
    }

    #[test]
    fn a_swapped_folder_is_not_followed_when_removing() {
        let m = Mac::new("swap");
        let p = PathBuf::from(m.add(Kind::SshKey, Some("old-key")).unwrap());
        let moved = m.root.join("moved");
        std::fs::rename(m.home.join(".ssh"), &moved).unwrap();
        symlink(&moved, m.home.join(".ssh")).unwrap();
        let r = m.commands().remove(None).unwrap();
        assert_eq!(r.left, [p.to_string_lossy()]);
        assert!(moved.join("old-key").exists());
    }

    #[test]
    fn a_failure_keeps_the_decoy_on_the_list() {
        let m = Mac::new("fail");
        let p = m.add(Kind::SshKey, None).unwrap();
        let c = Commands {
            dir: &m.data,
            ask: &|_, _| Ok(Answer::Failed),
        };
        assert_eq!(c.remove(None).unwrap().failed, [p.as_str()]);
        assert_eq!(m.listed(), [p]);
        assert!(c.add(&m.owner(), Kind::SshKey, None, None).is_err());
        assert_eq!(m.listed().len(), 1);
    }

    #[test]
    fn a_damaged_list_is_an_error_not_an_empty_one() {
        let m = Mac::new("damaged");
        std::fs::write(
            m.data.join(LIST),
            "{\"v\":1,\"decoys\":[{\"path\":\"/secret",
        )
        .unwrap();
        let e = format!("{:#}", m.add(Kind::SshKey, None).unwrap_err());
        assert!(e.contains("damaged") && !e.contains("/secret"), "{e}");
        assert_eq!(std::fs::read_dir(m.home.join(".ssh")).unwrap().count(), 0);
        // nor is a link followed
        std::fs::rename(m.data.join(LIST), m.data.join("other")).unwrap();
        symlink(m.data.join("other"), m.data.join(LIST)).unwrap();
        assert!(paths(&m.data).is_err());
    }

    #[test]
    fn the_daemon_notices_every_change_once() {
        let m = Mac::new("watch");
        let mut w = Watcher::new(&m.data);
        assert_eq!(w.changed().unwrap().unwrap(), Vec::<String>::new());
        assert!(w.changed().is_none());
        let p = m.add(Kind::SshKey, None).unwrap();
        assert_eq!(w.changed().unwrap().unwrap(), [p]);
        assert!(w.changed().is_none());
        m.commands().remove(None).unwrap();
        assert!(w.changed().unwrap().unwrap().is_empty());
        std::fs::write(m.data.join(LIST), "junk").unwrap();
        assert!(w.changed().unwrap().is_err());
        assert!(w.changed().is_none(), "reported once, not every 10 s");
    }

    #[test]
    fn suggested_names_and_contents_are_ordinary_and_never_repeat() {
        let mut r = Random::new().unwrap();
        for kind in Kind::value_variants().iter().copied() {
            let mut names = HashSet::new();
            for _ in 0..300 {
                let n = random_name(kind, &mut r).unwrap();
                check_name(&n, ".ssh").unwrap();
                for word in ["decoy", "fake", "honey", "trap", "leakky"] {
                    assert!(!n.contains(word), "{n}");
                }
                names.insert(n);
            }
            assert!(names.len() > 60, "{kind:?}: {}", names.len());
            let (a, b) = (
                random_contents(kind, &mut r).unwrap(),
                random_contents(kind, &mut r).unwrap(),
            );
            assert_ne!(a, b);
            assert!(!a.to_lowercase().contains("fake") && !a.contains("eakky"));
        }
    }

    #[test]
    fn the_ssh_key_is_well_formed_but_no_passphrase_opens_it() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        let m = Mac::new("key");
        let p = m.add(Kind::SshKey, None).unwrap();
        let keygen = |args: &[&str]| {
            Command::new("/usr/bin/ssh-keygen")
                .args(args)
                .args(["-f", &p])
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        // ssh reads the public half, so the format is right...
        let shown = keygen(&["-l"]);
        let text = String::from_utf8_lossy(&shown.stdout);
        assert!(shown.status.success() && text.contains("ED25519"), "{text}");
        // ...but there is no private half to get at
        for pass in ["", "password"] {
            assert!(!keygen(&["-y", "-P", pass]).status.success());
        }
    }

    #[test]
    fn exports_call_decoys_something_else() {
        let p = ["/Users/a/.ssh/old-nas.pem", "/Users/a/.aws/keys"].map(String::from);
        assert_eq!(
            export_names(&p),
            [
                ("old-nas.pem".to_owned(), "decoy1.pem".to_owned()),
                ("keys".to_owned(), "decoy2".to_owned())
            ]
        );
    }
}
