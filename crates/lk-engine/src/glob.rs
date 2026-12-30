//! Path globs used by rules and actor config.
//!
//! Syntax: `*` (within one path segment), `**` (any depth), `?`, `{a,b}`
//! alternation, a leading `~` (any user's home, since the daemon runs as root),
//! and a leading `!` in a list to negate. Matching is ASCII case-insensitive
//! because APFS is case-insensitive by default: `~/.SSH/ID_RSA` is the same file.
//! On Linux it isn't, but a file that differs only in case is worth a look too.

use anyhow::{bail, Context, Result};
use regex::Regex;

/// What `~` expands to. The daemon runs as root and watches every user.
/// Both systems' homes, so a recording replays the same on either.
pub const HOME_PREFIXES: &[&str] = &["/Users/*", "/var/root", "/home/*", "/root"];

fn expand_braces(p: &str) -> Result<Vec<String>> {
    let Some(open) = p.find('{') else {
        return Ok(vec![p.to_owned()]);
    };
    let mut depth = 0;
    let mut close = None;
    for (i, c) in p[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        bail!("unbalanced '{{' in glob {p:?}")
    };
    let (pre, body, post) = (&p[..open], &p[open + 1..close], &p[close + 1..]);
    // split body on top-level commas
    let mut parts = vec![];
    let (mut d, mut start) = (0, 0);
    for (i, c) in body.char_indices() {
        match c {
            '{' => d += 1,
            '}' => d -= 1,
            ',' if d == 0 => {
                parts.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&body[start..]);
    let mut out = vec![];
    for part in parts {
        out.extend(expand_braces(&format!("{pre}{part}{post}"))?);
    }
    Ok(out)
}

fn glob_to_regex(p: &str) -> String {
    let mut re = String::new();
    let chars: Vec<char> = p.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re
}

/// Expand one glob into its regex alternatives (braces and `~`).
fn alternatives(p: &str) -> Result<Vec<String>> {
    let mut out = vec![];
    for p in expand_braces(p)? {
        if p == "~" || p.starts_with("~/") {
            for home in HOME_PREFIXES {
                out.push(glob_to_regex(&format!("{home}{}", &p[1..])));
            }
        } else {
            out.push(glob_to_regex(&p));
        }
    }
    Ok(out)
}

fn compile_union(globs: &[&str]) -> Result<Option<Regex>> {
    if globs.is_empty() {
        return Ok(None);
    }
    let mut alts = vec![];
    for g in globs {
        alts.extend(alternatives(g).with_context(|| format!("glob {g:?}"))?);
    }
    let re = format!("(?i)^(?:{})$", alts.join("|"));
    Ok(Some(
        Regex::new(&re).with_context(|| format!("compiling globs {globs:?}"))?,
    ))
}

/// A list of globs: matches if any positive glob matches and no `!` glob does.
/// A list made only of negations matches everything not excluded.
#[derive(Debug, Clone)]
pub struct GlobSet {
    pos: Option<Regex>,
    neg: Option<Regex>,
    patterns: Vec<String>,
}

impl GlobSet {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<Self> {
        let (mut pos, mut neg) = (vec![], vec![]);
        for p in patterns {
            let p = p.as_ref();
            match p.strip_prefix('!') {
                Some(n) => neg.push(n),
                None => pos.push(p),
            }
        }
        Ok(Self {
            pos: compile_union(&pos)?,
            neg: compile_union(&neg)?,
            patterns: patterns.iter().map(|p| p.as_ref().to_owned()).collect(),
        })
    }

    pub fn is_match(&self, path: &str) -> bool {
        let pos = self.pos.as_ref().is_none_or(|r| r.is_match(path));
        pos && !self.neg.as_ref().is_some_and(|r| r.is_match(path))
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(globs: &[&str], path: &str) -> bool {
        GlobSet::new(globs).unwrap().is_match(path)
    }

    #[test]
    fn star_stays_in_segment() {
        assert!(m(&["/tmp/*.txt"], "/tmp/a.txt"));
        assert!(!m(&["/tmp/*.txt"], "/tmp/x/a.txt"));
        assert!(m(&["/tmp/**/a.txt"], "/tmp/a.txt"));
        assert!(m(&["/tmp/**/a.txt"], "/tmp/x/y/a.txt"));
        assert!(m(&["**/curl"], "/usr/bin/curl"));
        assert!(!m(&["**/curl"], "/usr/bin/curlish"));
    }

    #[test]
    fn home_and_negation() {
        let g = ["~/.ssh/id_*", "!~/.ssh/*.pub"];
        assert!(m(&g, "/Users/dev/.ssh/id_ed25519"));
        assert!(m(&g, "/var/root/.ssh/id_rsa"));
        assert!(m(&g, "/home/dev/.ssh/id_rsa") && m(&g, "/root/.ssh/id_rsa"));
        assert!(!m(&g, "/home/.ssh/id_rsa") && !m(&g, "/srv/home/dev/.ssh/id_rsa"));
        assert!(!m(&g, "/Users/dev/.ssh/id_ed25519.pub"));
        assert!(!m(&g, "/Users/dev/.ssh/known_hosts"));
        assert!(
            m(&g, "/Users/Dev/.SSH/ID_RSA"),
            "case-insensitive like APFS"
        );
    }

    #[test]
    fn braces() {
        let g = ["~/.{zshrc,zprofile,bash_profile}"];
        assert!(m(&g, "/Users/a/.zprofile"));
        assert!(!m(&g, "/Users/a/.zlogin"));
        assert!(m(&["/a/{b,c/{d,e}}/f"], "/a/c/e/f"));
        assert!(GlobSet::new(&["/a/{b"]).is_err());
    }

    #[test]
    fn regex_metachars_are_literal() {
        assert!(m(
            &["/Applications/Code Helper (Plugin).app/**"],
            "/Applications/Code Helper (Plugin).app/x"
        ));
        assert!(!m(&["/a.b"], "/aXb"));
    }
}
