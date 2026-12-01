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
        // user:pass@ in URLs
        (r"(://[^/\s:@]+:)[^@\s/]+@", "${1}[REDACTED]@"),
    ]
    .into_iter()
    .map(|(p, r)| (Regex::new(p).expect("valid redaction regex"), r))
    .collect()
});

/// Flags whose *next* argv element is a secret.
const SECRET_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
    "--access-key",
    "--auth-token",
    "--client-secret",
];

pub fn redact_str(s: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(s);
    for (re, rep) in PATTERNS.iter() {
        if re.is_match(&out) {
            out = Cow::Owned(re.replace_all(&out, *rep).into_owned());
        }
    }
    out
}

pub fn redact_args(args: &mut [String]) {
    let mut next_is_secret = false;
    for a in args.iter_mut() {
        if next_is_secret {
            *a = MASK.to_owned();
            next_is_secret = false;
            continue;
        }
        next_is_secret = SECRET_FLAGS.iter().any(|f| a.eq_ignore_ascii_case(f));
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
}
