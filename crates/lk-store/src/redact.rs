//! Secret redaction before anything is written to disk. ARCHITECTURE §7.
//!
//! Command lines often carry tokens (`curl -H "Authorization: Bearer …"`,
//! `--password=…`). The DB must not become the leak, so argv and finding
//! details pass through here first. Detection runs on the unredacted event
//! in memory; only storage sees the redacted copy.

use lk_schema::{Event, EventKind};
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

pub const MASK: &str = "[REDACTED]";

static PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let whole = "[REDACTED]";
    let keep1 = "${1}[REDACTED]";
    [
        // GitHub tokens
        (r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", whole),
        // OpenAI / Anthropic style keys (sk-…, sk-ant-…, sk-proj-…)
        (r"\bsk-[A-Za-z0-9_-]{16,}", whole),
        // AWS access key ids
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", whole),
        // JWTs
        (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", whole),
        // Slack, GitLab, npm
        (r"\bxox[abposr]-[A-Za-z0-9-]{10,}", whole),
        (r"\bglpat-[A-Za-z0-9_-]{20,}", whole),
        (r"\bnpm_[A-Za-z0-9]{36}\b", whole),
        // Authorization: Bearer / Basic
        (r"(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{12,}", keep1),
        // --password=…, -token:…
        (r"(?i)(--?(?:password|passwd|pass|token|secret|api[-_]?key|access[-_]?key|auth[-_]?token|client[-_]?secret)[=:])\S+", keep1),
        // KEY=value assignments (env-style, query strings)
        (r"(?i)(\b[A-Z0-9_]*(?:PASSWORD|TOKEN|SECRET|API_?KEY)=)[^&\s]+", keep1),
        // --password …, inside a longer command
        (r#"(?i)(--(?:password|passwd|passphrase|token|secret|api-?key|access-key|auth-token|client-secret)\s+)(?:"[^"]*"?|'[^']*'?|[^\s"']+)"#, keep1),
        // X-Api-Key: …, "password": "…"
        (r#"(?i)(\b[a-z_-]*(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?key)\\?["']?\s*:\s*)(?:\\?"[^"]*"?|'[^']*'?|[^\s"',}&]+)"#, keep1),
        (r#"(?i)(\bauthorization\s*:\s*(?:[a-z]+\s+)?)[^\s"']+"#, keep1),
        (r#"(?i)(\bcookie\s*:\s*)[^"'\n]+"#, keep1),
        // openssl: pass:…
        (r"(\bpass:)\S+", keep1),
        // user:pass@ in URLs
        (r"(://[^/\s:@]+:)[^@\s/]+@", "${1}[REDACTED]@"),
    ]
    .into_iter()
    .map(|(p, r)| (Regex::new(p).expect("valid redaction regex"), r))
    .collect()
});

/// Flags whose *next* argv element is a secret, whatever the program.
const SECRET_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--passphrase",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
    "--access-key",
    "--auth-token",
    "--client-secret",
];

/// curl's short options that take no value, so `u` can follow them: `-su`.
const CURL_SWITCHES: &str = "#012346:aBfgGiIjJklLMnNOpqRsSvVZ";

/// Where the login starts in a curl word: `-ubob:x`, `-su`, `--user=bob:x`.
/// The end of the word means it's the next one.
fn curl_login(w: &str) -> Option<usize> {
    for f in ["--user=", "--proxy-user="] {
        if w.starts_with(f) {
            return Some(f.len());
        }
    }
    let short = w.strip_prefix('-').filter(|s| !s.starts_with('-'))?;
    let at = short.find(|c| !CURL_SWITCHES.contains(c))?;
    short[at..].starts_with(['u', 'U']).then_some(at + 2)
}

/// Where the secrets are in a command: (word, offset of the secret in it).
/// Short flags mean different things to different programs (`-p` is a port
/// for ssh, a password for sshpass), so these go by the program's name.
fn command_secrets(words: &[&str]) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let (mut prog, mut sub) = ("", "");
    // The previous word was a flag: its value is a secret, or `user:secret`.
    let (mut value, mut login) = (false, false);
    for (i, w) in words.iter().enumerate() {
        if std::mem::take(&mut value) {
            out.push((i, 0));
            continue;
        }
        if std::mem::take(&mut login) {
            out.extend(w.find(':').map(|c| (i, c + 1)));
            continue;
        }
        if SECRET_FLAGS.iter().any(|f| w.eq_ignore_ascii_case(f)) {
            value = true;
            continue;
        }
        if !w.starts_with('-') {
            let name = w.rsplit('/').next().unwrap_or(w);
            match name.trim_start_matches(['(', '$', '`']) {
                p @ ("curl" | "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "sshpass"
                | "security" | "zip" | "unzip" | "7z" | "7za" | "7zz" | "rar" | "unrar"
                | "openssl" | "redis-cli" | "docker" | "podman" | "ldapsearch") => {
                    (prog, sub) = (p, "");
                }
                _ if sub.is_empty() => sub = w,
                // A flag's value can come first: `docker -H host login`. But
                // `docker run --name login` isn't a login.
                "login"
                    if matches!(prog, "docker" | "podman")
                        && !matches!(sub, "run" | "create" | "container" | "compose" | "exec") =>
                {
                    sub = w
                }
                _ => {}
            }
            continue;
        }
        let flag = match prog {
            "sshpass" => "-p",
            "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "7z" | "7za" | "7zz" | "rar"
            | "unrar" => {
                // Only ever joined to its value: `-pSECRET`
                if w.len() > 2 && w.starts_with("-p") {
                    out.push((i, 2));
                }
                continue;
            }
            "security" if sub.contains("keychain") => "-p",
            "security" if sub.starts_with("add-") => "-w",
            "security" if sub == "import" => "-P",
            "security" if sub == "set-key-partition-list" => "-k",
            "zip" | "unzip" => "-P",
            "openssl" => "-k",
            "redis-cli" => "-a",
            "docker" | "podman" if sub == "login" => "-p",
            "ldapsearch" => "-w",
            "curl" => {
                if matches!(*w, "--user" | "--proxy-user") {
                    login = true;
                } else if let Some(from) = curl_login(w) {
                    if from == w.len() {
                        login = true;
                    } else {
                        out.extend(w[from..].find(':').map(|c| (i, from + c + 1)));
                    }
                }
                continue;
            }
            _ => continue,
        };
        if *w == flag {
            value = true;
        } else if w.starts_with(flag) && prog != "openssl" {
            out.push((i, flag.len()));
        }
    }
    out
}

/// Words of a command line, as byte ranges without their outer quotes.
fn words(s: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = vec![];
    let (mut start, mut quote) = (None, None);
    let mut push = |from: usize, to: usize| {
        let w = &s[from..to];
        let quoted = w.len() > 1 && w.starts_with(['"', '\'']) && w.ends_with(&w[..1]);
        out.push(if quoted { from + 1..to - 1 } else { from..to });
    };
    for (i, c) in s.char_indices() {
        if quote.is_none() && c.is_whitespace() {
            if let Some(from) = start.take() {
                push(from, i);
            }
            continue;
        }
        start.get_or_insert(i);
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '"' | '\'') {
            quote = Some(c);
        }
    }
    if let Some(from) = start {
        push(from, s.len());
    }
    out
}

/// A command written out as text, as in `sh -c "…"` or a finding's details.
fn redact_command(s: &str) -> Option<String> {
    let at = words(s);
    if at.len() < 2 {
        return None;
    }
    let list: Vec<&str> = at.iter().map(|r| &s[r.clone()]).collect();
    let secrets = command_secrets(&list);
    let (mut out, mut done) = (String::new(), 0);
    for (i, r) in at.iter().enumerate() {
        let (from, new) = if let Some((_, off)) = secrets.iter().find(|(w, _)| *w == i) {
            (r.start + off, MASK.to_owned())
        } else if let Some(inner) = list[i]
            .contains(char::is_whitespace)
            .then(|| redact_command(list[i]))
            .flatten()
        {
            (r.start, inner)
        } else {
            continue;
        };
        out.push_str(&s[done..from]);
        out.push_str(&new);
        done = r.end;
    }
    out.push_str(&s[done..]);
    (out != s).then_some(out)
}

pub fn redact_str(s: &str) -> Cow<'_, str> {
    let mut out = redact_command(s).map_or(Cow::Borrowed(s), Cow::Owned);
    for (re, rep) in PATTERNS.iter() {
        if re.is_match(&out) {
            out = Cow::Owned(re.replace_all(&out, *rep).into_owned());
        }
    }
    out
}

pub fn redact_args(args: &mut [String]) {
    let list: Vec<&str> = args.iter().map(String::as_str).collect();
    for (i, from) in command_secrets(&list) {
        args[i].replace_range(from.., MASK);
    }
    for a in args.iter_mut() {
        if let Cow::Owned(r) = redact_str(a) {
            *a = r;
        }
    }
}

pub fn redact_event(ev: &mut Event) {
    redact_args(&mut ev.process.args);
    match &mut ev.kind {
        EventKind::ProcessExec { child, .. } => redact_args(&mut child.args),
        // MCP launch args can carry tokens (`--api-key …`).
        EventKind::InventoryChanged { item, .. } => redact_args(&mut item.args),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> String {
        redact_str(s).into_owned()
    }

    #[test]
    fn token_shapes() {
        assert_eq!(r("ghp_abcdefghijklmnopqrstuvwxyz0123"), MASK);
        assert_eq!(r("key=sk-ant-api03-AAAAAAAAAAAAAAAAAAAA"), "key=[REDACTED]");
        assert_eq!(r("AKIAIOSFODNN7EXAMPLE"), MASK);
        assert_eq!(
            r("Authorization: Bearer abcdef123456789xyz"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(r("--password=hunter2"), "--password=[REDACTED]");
        assert_eq!(r("GITHUB_TOKEN=abc123"), "GITHUB_TOKEN=[REDACTED]");
        assert_eq!(
            r("https://bob:s3cret@example.com/x"),
            "https://bob:[REDACTED]@example.com/x"
        );
        assert_eq!(
            r("eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4f"),
            MASK
        );
    }

    #[test]
    fn leaves_ordinary_args() {
        for s in [
            "curl",
            "-X",
            "POST",
            "https://example.com/api",
            "--data-binary",
            "@/Users/a/file",
            "skeleton-key",
        ] {
            assert_eq!(r(s), s);
        }
    }

    #[test]
    fn next_arg_after_secret_flag() {
        let mut a: Vec<String> = ["tool", "--token", "plainvalue", "--verbose"]
            .map(String::from)
            .to_vec();
        redact_args(&mut a);
        assert_eq!(a, ["tool", "--token", MASK, "--verbose"]);
    }

    /// Every way of typing a password here, as separate words and as one
    /// line of shell.
    #[test]
    fn passwords_in_common_commands() {
        for cmd in [
            "curl -u bob:SECRET https://x.test",
            "curl -su bob:SECRET https://x.test",
            "curl -ubob:SECRET https://x.test",
            "curl -sSLubob:SECRET https://x.test",
            "/usr/bin/curl --user=bob:SECRET https://x.test",
            "curl --proxy-user bob:SECRET https://x.test",
            "curl -H X-Api-Key:SECRET https://x.test",
            "curl -d {\"password\":\"SECRET\"} https://x.test",
            "mysql -uroot -pSECRET db",
            "sshpass -p SECRET ssh host",
            "sshpass -pSECRET ssh host",
            "security unlock-keychain -p SECRET login.keychain",
            "security add-generic-password -a me -s svc -w SECRET",
            "security add-generic-password -a login -w SECRET",
            "security unlock-keychain login -p SECRET",
            "docker -H host --debug login -p SECRET",
            "security set-key-partition-list -S apple: -s -k SECRET",
            "zip -r -P SECRET a.zip b",
            "7z a -pSECRET a.7z b",
            "openssl enc -aes256 -k SECRET",
            "openssl enc -aes256 -pass pass:SECRET",
            "redis-cli -a SECRET ping",
            "docker login -u me -p SECRET",
            "docker -H host --context prod login -u me -p SECRET",
            "podman --root /x login -pSECRET",
            "sudo mysqldump --password SECRET db",
        ] {
            let mut a: Vec<String> = cmd.split(' ').map(String::from).collect();
            redact_args(&mut a);
            assert!(!a.join(" ").contains("SECRET"), "{a:?}");
            assert_eq!(a.len(), cmd.split(' ').count());
            for line in [
                cmd.to_owned(),
                format!("cd /x && {cmd}"),
                format!("sh -c '{cmd}'"),
            ] {
                assert!(!r(&line).contains("SECRET"), "{}", r(&line));
            }
        }
        assert_eq!(
            r("curl -H 'X-Api-Key: SECRET' u"),
            "curl -H 'X-Api-Key: [REDACTED]' u"
        );
        assert_eq!(
            r("curl -H \"Cookie: a=1; b=2\" u"),
            "curl -H \"Cookie: [REDACTED]\" u"
        );
        assert_eq!(r("curl -u 'bob:two words' u"), "curl -u 'bob:[REDACTED]' u");
        assert_eq!(
            r("Authorization: token abc"),
            "Authorization: token [REDACTED]"
        );
    }

    /// The same letters with another meaning are evidence, and stay.
    #[test]
    fn leaves_ordinary_commands() {
        for s in [
            "ssh -p 2222 host",
            "mkdir -p /tmp/a",
            "docker run -p 8080:80 nginx",
            "docker -H host run -p 8080:80 nginx",
            "docker run --name login -p 8080:80 nginx",
            "curl -o out -fsSL https://x.test/a:b",
            "curl -bu https://x.test",
            "curl -ou https://x.test",
            "security find-generic-password -w -s Chrome",
            "mysql -u root -p db",
            "zip -r a.zip /Users/a/Documents",
            "tool --verbose  'two  spaces' é \"open quote",
            "read ~/.ssh/id_ed25519, then sent 3 KB to x.test",
        ] {
            assert_eq!(r(s), s);
        }
    }
}
