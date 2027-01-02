//! Canonical Leakky data model.
//!
//! This crate is the **contract** between sensors (Rust in v1, Swift system
//! extensions in v2) and the engine. Sensors emit [`Event`]s as NDJSON; the
//! engine never sees sensor-specific formats. Keep it logic-free and additive:
//! new fields must be `#[serde(default)]` so older sensors keep working.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

/// Milliseconds since Unix epoch.
pub type TsMs = i64;

/// One normalized observation from a sensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    #[serde(default = "schema_version")]
    pub v: u32,
    pub ts: TsMs,
    pub source: Source,
    /// The process that performed the action.
    pub process: ProcessRef,
    pub kind: EventKind,
    /// Filled in by the engine's attribution stage, never by sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<Attribution>,
}

fn schema_version() -> u32 {
    SCHEMA_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// eslogger subprocess (v1)
    Es,
    /// eBPF programs in the Linux kernel
    Kernel,
    /// nettop/lsof polling (v1)
    NetPoll,
    /// FSEvents + snapshot diffs (v1)
    Persist,
    /// installed extensions / MCP config scan
    Inventory,
    /// website names seen locally in DNS answers and TLS handshakes
    Names,
    /// native EndpointSecurity system extension (v2)
    EsNative,
    /// NEFilterDataProvider system extension (v2)
    Ne,
    /// offline replay of a fixture file
    Replay,
}

/// Identity of a process as seen by the sensor at event time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: i32,
    /// pid generation from the audit token; disambiguates pid reuse.
    #[serde(default)]
    pub pidversion: Option<u32>,
    #[serde(default)]
    pub ppid: Option<i32>,
    /// ES responsible process — survives XPC/launchd hops where ppid does not.
    #[serde(default)]
    pub responsible_pid: Option<i32>,
    #[serde(default)]
    pub exe: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub signing_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub is_platform_binary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    ProcessExec {
        child: ProcessRef,
        /// Only `DYLD_*` entries of the new image's environment (never the
        /// full env: it holds secrets). Library injection signal (T6).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dyld_env: Vec<String>,
    },
    ProcessFork {
        child_pid: i32,
    },
    ProcessExit {
        status: Option<i32>,
    },

    FileOpen {
        path: String,
        access: FileAccess,
    },
    FileWrite {
        path: String,
    },
    FileRename {
        from: String,
        to: String,
    },
    FileUnlink {
        path: String,
    },
    FileCreate {
        path: String,
    },

    NetConnection {
        proto: NetProto,
        local: Option<String>,
        remote: String,
        remote_host: Option<String>,
        state: Option<String>,
    },
    NetBytes {
        bytes_in: u64,
        bytes_out: u64,
        interval_ms: u64,
    },

    TccModify {
        service: String,
        client: String,
        granted: bool,
    },
    PersistenceAdded {
        item: PersistenceItem,
    },
    PersistenceRemoved {
        item: PersistenceItem,
    },

    /// get_task / get_task_read / remote_thread_create (macOS), or memory /
    /// environment (Linux), of another process
    ProcessAccess {
        target_pid: i32,
        access: String,
    },
    PrivilegeEscalation {
        method: String,
        target_user: Option<String>,
        success: Option<bool>,
    },
    LocalIpc {
        kind: String,
        path_or_service: String,
    },

    MalwareDetected {
        name: String,
        path: Option<String>,
    },
    /// The process's code signature became invalid at runtime (code pages
    /// modified after launch).
    CodeSignatureInvalidated,
    /// Screen Sharing / remote session attached.
    ScreenSharing {
        attached: bool,
        source: Option<String>,
        viewer: Option<String>,
        success: Option<bool>,
    },
    InventoryChanged {
        item: InventoryItem,
        change: Change,
    },

    /// An address was seen to belong to a website name (from a DNS answer
    /// or the name an app sent when opening a secure connection). Used to
    /// name network destinations; never stored on its own.
    HostnameSeen {
        ip: String,
        host: String,
        /// "dns" or "tls"
        via: String,
    },

    /// Sensor self-reporting (dropped events, degraded mode, restarts).
    SensorHealth {
        sensor: Source,
        status: String,
        detail: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAccess {
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceItem {
    /// launch_agent | launch_daemon | login_item | btm | cron | shell_rc | ssh_authorized_keys | git_hook
    pub item_type: String,
    pub path: Option<String>,
    pub program: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryItem {
    /// ide_extension | mcp_server | browser_extension
    pub item_type: String,
    /// e.g. "vscode", "cursor", "claude-code"
    pub host: String,
    /// e.g. "ms-python.python" or MCP server name
    pub id: String,
    pub version: Option<String>,
    pub path: Option<String>,
    /// MCP servers: how the client launches it (feeds attribution).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Updated,
    /// Already installed when the inventory was first taken (not a change).
    Present,
}

// ---------------------------------------------------------------------------
// Attribution (engine output)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attribution {
    /// Most specific actor we could resolve.
    pub actor: Actor,
    pub confidence: Confidence,
    /// Ancestry chain, nearest first: e.g. [curl, zsh, node(claude), iTerm2].
    pub chain: Vec<Actor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Actor {
    IdeExtension {
        ide: String,
        extension_id: String,
        version: Option<String>,
    },
    /// Shared extension host where we could not pin a single extension.
    ExtensionHost {
        ide: String,
        candidates: Vec<String>,
    },
    AiAgent {
        name: String,
    },
    McpServer {
        client: String,
        name: String,
    },
    App {
        bundle_id: String,
        team_id: Option<String>,
    },
    Binary {
        exe: String,
        signing_id: Option<String>,
    },
}

impl Actor {
    /// Stable key used for baselines and the `actors` table.
    pub fn key(&self) -> String {
        match self {
            Actor::IdeExtension {
                ide, extension_id, ..
            } => format!("ext:{ide}:{extension_id}"),
            Actor::ExtensionHost { ide, .. } => format!("exthost:{ide}"),
            Actor::AiAgent { name } => format!("agent:{name}"),
            Actor::McpServer { client, name } => format!("mcp:{client}:{name}"),
            Actor::App { bundle_id, .. } => format!("app:{bundle_id}"),
            Actor::Binary { exe, .. } => format!("bin:{exe}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    None,
    Low,
    Medium,
    High,
}

// ---------------------------------------------------------------------------
// Detection output
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 1.0,
            Severity::Medium => 5.0,
            Severity::High => 20.0,
            Severity::Critical => 50.0,
        }
    }
}

/// A single detector hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub ts: TsMs,
    pub actor: Actor,
    pub confidence: Confidence,
    /// Human-readable explanation of why this fired.
    pub detail: String,
    pub tags: Vec<String>,
    /// Indices/ids of supporting events (store-assigned ids once persisted).
    #[serde(default)]
    pub event_ids: Vec<i64>,
    /// For multi-step detections (correlator): the events that make up the
    /// sequence, in order, each with its attribution. Lets the UI tell the
    /// story ("1. read X  2. 7 s later sent data to Y") without re-querying.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Event>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_roundtrip_json() {
        let ev = Event {
            v: SCHEMA_VERSION,
            ts: 1,
            source: Source::Es,
            process: ProcessRef {
                pid: 42,
                exe: Some("/usr/bin/curl".into()),
                ..Default::default()
            },
            kind: EventKind::FileOpen {
                path: "/Users/x/.ssh/id_ed25519".into(),
                access: FileAccess::Read,
            },
            attribution: None,
        };
        let s = serde_json::to_string(&ev).unwrap();
        assert!(s.contains("\"type\":\"file_open\""));
        let back: Event = serde_json::from_str(&s).unwrap();
        assert_eq!(back.process.pid, 42);
    }
}
