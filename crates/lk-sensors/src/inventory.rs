//! `inventory` sensor: what's installed. ARCHITECTURE §4.4.
//!
//! Every `interval` (default 5 min) for every user:
//! - IDE extensions: VS Code / Insiders / Cursor / Windsurf / VSCodium
//!   (`~/.<ide>/extensions/<publisher.name-version>`) and JetBrains plugins
//!   (`~/Library/Application Support/JetBrains/<Product>/plugins/<plugin>`).
//! - MCP servers: Claude Code (`~/.claude.json` global + per-project, and each
//!   project's `.mcp.json`), Claude Desktop, Cursor, Windsurf, VS Code,
//!   Gemini CLI (JSON) and Codex (`~/.codex/config.toml`).
//!
//! Emits `inventory_changed` with `added` / `updated` / `removed` against the
//! saved snapshot; the very first scan reports everything as `present`.
//! MCP items carry `command`/`args`, which the engine uses to attribute MCP
//! server processes. Env blocks are never read (they hold API keys).

use crate::{in_scope, now_ms, watched_homes, Check, CheckStatus, EventTx, Sensor};
use lk_schema::{Change, Event, EventKind, InventoryItem, ProcessRef, Source};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::JoinHandle;

pub struct InventorySensor {
    pub interval: Duration,
    pub state_path: Option<PathBuf>,
    /// Watch every user's home, not just the logged-in user's.
    pub all_users: bool,
}

impl Default for InventorySensor {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(300),
            state_path: None,
            all_users: false,
        }
    }
}

const VSCODE_FAMILY: &[(&str, &str)] = &[
    (".vscode/extensions", "vscode"),
    (".vscode-insiders/extensions", "vscode-insiders"),
    (".cursor/extensions", "cursor"),
    (".windsurf/extensions", "windsurf"),
    (".vscode-oss/extensions", "vscodium"),
];

/// (client, path relative to home, key holding the servers map)
const MCP_JSON: &[(&str, &str, &str)] = &[
    (
        "claude-desktop",
        "Library/Application Support/Claude/claude_desktop_config.json",
        "mcpServers",
    ),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    (
        "windsurf",
        ".codeium/windsurf/mcp_config.json",
        "mcpServers",
    ),
    (
        "vscode",
        "Library/Application Support/Code/User/mcp.json",
        "servers",
    ),
    ("gemini-cli", ".gemini/settings.json", "mcpServers"),
];

/// (item_type, host, id, config path). The path is part of the identity only
/// for MCP servers (the same name can live in several configs); extension
/// dirs embed the version, so keying them by path would turn every update
/// into remove + add.
pub type Key = (String, String, String, String);

fn key(i: &InventoryItem) -> Key {
    let path = if i.item_type == "mcp_server" {
        i.path.clone().unwrap_or_default()
    } else {
        String::new()
    };
    (i.item_type.clone(), i.host.clone(), i.id.clone(), path)
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_slice(&crate::read_local(p).ok()?).ok()
}

fn vscode_extension(dir: &Path, host: &str) -> Option<InventoryItem> {
    let name = dir.file_name()?.to_str()?;
    if name.starts_with('.') || !dir.is_dir() {
        return None;
    }
    let pkg = read_json(&dir.join("package.json"));
    let (id, version) = match &pkg {
        Some(p) if p["publisher"].is_string() && p["name"].is_string() => (
            format!("{}.{}", p["publisher"].as_str()?, p["name"].as_str()?).to_ascii_lowercase(),
            p["version"].as_str().map(str::to_owned),
        ),
        _ => {
            let b = name.as_bytes();
            let cut = (1..b.len()).find(|&i| b[i - 1] == b'-' && b[i].is_ascii_digit());
            match cut {
                Some(i) => (name[..i - 1].to_owned(), Some(name[i..].to_owned())),
                None => (name.to_owned(), None),
            }
        }
    };
    Some(InventoryItem {
        item_type: "ide_extension".into(),
        host: host.into(),
        id,
        version,
        path: Some(dir.display().to_string()),
        command: None,
        args: vec![],
    })
}

fn mcp_item(client: &str, name: &str, v: &Value, source: &Path) -> InventoryItem {
    let command = v["command"].as_str().map(str::to_owned).or_else(|| {
        // remote servers: keep the URL as the "command" so changes are visible
        v["url"]
            .as_str()
            .or(v["serverUrl"].as_str())
            .map(str::to_owned)
    });
    let args = v["args"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    InventoryItem {
        item_type: "mcp_server".into(),
        host: client.into(),
        id: name.into(),
        version: None,
        path: Some(source.display().to_string()),
        command,
        args,
    }
}

fn mcp_from_map(client: &str, map: &Value, source: &Path, out: &mut Vec<InventoryItem>) {
    if let Some(m) = map.as_object() {
        for (name, v) in m {
            out.push(mcp_item(client, name, v, source));
        }
    }
}

fn codex_mcp(path: &Path, out: &mut Vec<InventoryItem>) {
    let Some(text) = crate::read_local(path)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return;
    };
    let Ok(doc) = text.parse::<toml::Table>() else {
        return;
    };
    let Some(servers) = doc.get("mcp_servers").and_then(|v| v.as_table()) else {
        return;
    };
    for (name, v) in servers {
        // toml → json so mcp_item handles both formats
        let j = serde_json::to_value(v).unwrap_or(Value::Null);
        out.push(mcp_item("codex", name, &j, path));
    }
}

/// Full inventory for the given home directories.
pub fn scan(homes: &[PathBuf]) -> Vec<InventoryItem> {
    let mut out = vec![];
    for h in homes {
        for (rel, host) in VSCODE_FAMILY {
            if let Ok(rd) = std::fs::read_dir(h.join(rel)) {
                out.extend(
                    rd.flatten()
                        .filter_map(|e| vscode_extension(&e.path(), host)),
                );
            }
        }
        if let Ok(products) = std::fs::read_dir(h.join("Library/Application Support/JetBrains")) {
            for prod in products.flatten() {
                let product = prod.file_name().to_string_lossy().into_owned();
                if let Ok(rd) = std::fs::read_dir(prod.path().join("plugins")) {
                    for p in rd.flatten() {
                        let id = p
                            .file_name()
                            .to_string_lossy()
                            .trim_end_matches(".jar")
                            .to_owned();
                        if id.starts_with('.') {
                            continue;
                        }
                        out.push(InventoryItem {
                            item_type: "ide_extension".into(),
                            host: format!("jetbrains:{product}"),
                            id,
                            version: None,
                            path: Some(p.path().display().to_string()),
                            command: None,
                            args: vec![],
                        });
                    }
                }
            }
        }
        // Claude Code: global + per-project servers, and each project's .mcp.json
        let cj = h.join(".claude.json");
        if let Some(v) = read_json(&cj) {
            mcp_from_map("claude-code", &v["mcpServers"], &cj, &mut out);
            if let Some(projects) = v["projects"].as_object() {
                for (dir, p) in projects {
                    mcp_from_map("claude-code", &p["mcpServers"], &cj, &mut out);
                    let dot = Path::new(dir).join(".mcp.json");
                    if let Some(m) = read_json(&dot) {
                        mcp_from_map("claude-code", &m["mcpServers"], &dot, &mut out);
                    }
                }
            }
        }
        for (client, rel, k) in MCP_JSON {
            let p = h.join(rel);
            if let Some(v) = read_json(&p) {
                mcp_from_map(client, &v[*k], &p, &mut out);
            }
        }
        codex_mcp(&h.join(".codex/config.toml"), &mut out);
    }
    out.sort_by_key(key);
    out.dedup_by_key(|i| key(i));
    out
}

/// Changes between two scans. `old = None` means first scan → all `Present`.
pub fn diff(old: Option<&[InventoryItem]>, new: &[InventoryItem]) -> Vec<(InventoryItem, Change)> {
    let Some(old) = old else {
        return new.iter().map(|i| (i.clone(), Change::Present)).collect();
    };
    let om: BTreeMap<Key, &InventoryItem> = old.iter().map(|i| (key(i), i)).collect();
    let nm: BTreeMap<Key, &InventoryItem> = new.iter().map(|i| (key(i), i)).collect();
    let mut out = vec![];
    for (k, i) in &nm {
        match om.get(k) {
            None => out.push(((*i).clone(), Change::Added)),
            Some(o) if o.version != i.version || o.command != i.command || o.args != i.args => {
                out.push(((*i).clone(), Change::Updated))
            }
            _ => {}
        }
    }
    for (k, i) in &om {
        if !nm.contains_key(k) {
            out.push(((*i).clone(), Change::Removed));
        }
    }
    out
}

impl Sensor for InventorySensor {
    fn name(&self) -> &'static str {
        "inventory"
    }

    fn check(&self) -> Vec<Check> {
        let n = scan(&watched_homes(self.all_users)).len();
        vec![Check::new(
            "inventory",
            CheckStatus::Ok,
            Some(&format!("{n} IDE extensions + MCP servers visible")),
        )]
    }

    fn spawn(self: Box<Self>, tx: EventTx) -> JoinHandle<anyhow::Result<()>> {
        tokio::spawn(async move {
            let state = self.state_path.clone();
            let mut prev: Option<Vec<InventoryItem>> = state
                .as_deref()
                .and_then(|p| serde_json::from_slice(&std::fs::read(p).ok()?).ok());
            let mut tick = tokio::time::interval(self.interval);
            loop {
                tick.tick().await;
                let homes = watched_homes(self.all_users);
                let h2 = homes.clone();
                let mut items = tokio::task::spawn_blocking(move || scan(&h2)).await?;
                // Keep items outside the watched homes as they were (see
                // persistence.rs): no false "removed"/"added" when scope moves.
                if let Some(old) = &prev {
                    items.extend(
                        old.iter()
                            .filter(|i| i.path.as_deref().is_some_and(|p| !in_scope(p, &homes)))
                            .cloned(),
                    );
                }
                let changes = diff(prev.as_deref(), &items);
                for (item, change) in changes {
                    let ev = Event {
                        v: lk_schema::SCHEMA_VERSION,
                        ts: now_ms(),
                        source: Source::Inventory,
                        process: ProcessRef {
                            pid: std::process::id() as i32,
                            ..Default::default()
                        },
                        kind: EventKind::InventoryChanged { item, change },
                        attribution: None,
                    };
                    if tx.send(ev).await.is_err() {
                        return Ok(());
                    }
                }
                let beat = crate::health_event(
                    Source::Inventory,
                    "ok",
                    format!("{} extensions, plugins and MCP servers known", items.len()),
                );
                if tx.send(beat).await.is_err() {
                    return Ok(());
                }
                if let Some(p) = &state {
                    if let Ok(b) = serde_json::to_vec(&items) {
                        let _ = crate::write_private(p, &b);
                    }
                }
                prev = Some(items);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_extensions_and_mcp_configs() {
        let home = std::env::temp_dir().join(format!("lg-inv-{}", std::process::id()));
        let ext = home.join(".cursor/extensions/ms-python.python-2024.1.0-darwin-arm64");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(
            ext.join("package.json"),
            r#"{"publisher":"ms-python","name":"python","version":"2024.1.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(
            home.join("Library/Application Support/JetBrains/PyCharm2026.2/plugins/ideavim"),
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::write(home.join(".codex/config.toml"), "[mcp_servers.repl]\ncommand = \"node\"\nargs = [\"repl.js\"]\n[mcp_servers.repl.env]\nTOKEN = \"secret\"\n").unwrap();
        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"figma":{"type":"http","url":"https://mcp.figma.com/mcp"}},
                "projects":{"/nonexistent/proj":{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}}}"#,
        )
        .unwrap();
        let items = scan(std::slice::from_ref(&home));
        std::fs::remove_dir_all(&home).ok();
        let find = |id: &str| {
            items
                .iter()
                .find(|i| i.id == id)
                .unwrap_or_else(|| panic!("{id} in {items:#?}"))
        };
        assert_eq!(
            find("ms-python.python").version.as_deref(),
            Some("2024.1.0")
        );
        assert_eq!(find("ideavim").host, "jetbrains:PyCharm2026.2");
        assert_eq!(find("repl").args, ["repl.js"]);
        assert_eq!(
            find("figma").command.as_deref(),
            Some("https://mcp.figma.com/mcp")
        );
        assert_eq!(find("fs").host, "claude-code");
        assert!(
            !format!("{items:?}").contains("secret"),
            "env must not be read"
        );
    }

    #[test]
    fn diffs() {
        let item = |id: &str, v: &str| InventoryItem {
            item_type: "ide_extension".into(),
            host: "cursor".into(),
            id: id.into(),
            version: Some(v.into()),
            path: Some(format!("/x/{id}")),
            command: None,
            args: vec![],
        };
        let a = vec![item("a", "1"), item("b", "1")];
        assert!(diff(None, &a).iter().all(|(_, c)| *c == Change::Present));
        let b = vec![item("a", "2"), item("c", "1")];
        let d: Vec<(String, Change)> = diff(Some(&a), &b)
            .into_iter()
            .map(|(i, c)| (i.id, c))
            .collect();
        assert!(d.contains(&("a".into(), Change::Updated)));
        assert!(d.contains(&("c".into(), Change::Added)));
        assert!(d.contains(&("b".into(), Change::Removed)));
    }
}
