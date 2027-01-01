# Leakky — Architecture & Design

> Status: **v0.1**

Leakky is a local-only, always-on monitor for macOS that watches what developer
tooling (IDEs, IDE extensions, AI coding agents like Claude Code / Codex, MCP servers,
npm/pip install scripts, open-source CLIs) actually does on the machine, and alerts when
something looks like data leakage, credential theft, persistence, or abuse of granted
permissions.

---

## 1. Goals and non-goals

### Goals
1. **Visibility** – a per-app *and per-IDE-extension* timeline of: processes spawned,
   sensitive files touched, network destinations contacted, permissions granted,
   persistence installed.
2. **Detection** – deterministic rules + learned baselines + a correlation layer
   ("read `~/.aws/credentials` then opened a new outbound connection within 10 s").
3. **Explainability** – every alert links to the raw events and the attribution chain
   (`event → pid → process tree → app → extension`).
4. **Local only** – no telemetry, no cloud, no LLM. The monitor must never become a leak
   itself.
5. **Low overhead** – budget: < 3 % of one core average, < 150 MB RSS.
6. **Dev-friendly** – clone → `cargo build` → `sudo leakky run`. No Apple
   entitlement or SIP change required for v1.

### Non-goals (for now)
- **Blocking / enforcement.** v1 alerts and logs only. (Design keeps a seam for it.)
- Antivirus / malware signature scanning (XProtect already does this; we *consume*
  `xp_malware_detected` events).
- Protecting against a root-level / kernel attacker. If something already has root it can
  kill us. We aim at the realistic threat: user-level code you invited in.
- Multi-machine / fleet management.

---

## 2. Threat model

| # | Threat actor | Example | Primary signals |
|---|---|---|---|
| T1 | Malicious or compromised IDE extension | Typosquatted VS Code/Cursor extension that reads `~/.ssh/id_*` and POSTs it | extension-host `open` on sensitive path → network egress to new domain |
| T2 | AI coding agent going off-script | Agent `cat`s `.env` / `~/.aws/credentials`, or runs `curl -d @file` | child-process exec with exfil-shaped args; sensitive reads by agent subtree |
| T3 | Malicious MCP server | Local MCP server reading browser cookies, Keychain DBs | MCP process (child of claude/cursor) opening `Cookies`, `Login Data`, `*.keychain-db` |
| T4 | Supply-chain install scripts | `npm install` postinstall / `pip` setup.py drops a LaunchAgent | `btm_launch_item_add`, writes to `~/Library/LaunchAgents`, `crontab` |
| T5 | Permission abuse | App with Accessibility / Screen Recording / Full Disk Access doing more than expected | `tcc_modify` grants, screen-capture APIs, `get_task` on other processes |
| T6 | Process injection / inspection | Tool reading another process's memory (token theft from browser/IDE) | `get_task`, `get_task_read`, `remote_thread_create`, `DYLD_INSERT_LIBRARIES` in exec env |
| T7 | Token/secret harvesting by "helpful" tools | Telemetry SDK slurping `~/.gitconfig`, `~/.npmrc`, `~/.claude*`, `~/.codex/auth.json` | reads of credential files by processes not owning them |

**Out of scope:** physical access, kernel exploits, attacker with root before Leakky
starts, attacks via already-trusted Apple system daemons.

---

## 3. High-level architecture

```
 ┌──────────────────────────────── SENSORS ─────────────────────────────────┐
 │  v1 (no entitlement, needs root + Full Disk Access)                       │
 │   • es (eslogger subprocess, JSON)   exec/fork/exit/open/rename/unlink/   │
 │                                      tcc_modify/btm_launch_item_add/      │
 │                                      get_task/remote_thread_create/...    │
 │   • net (poll nettop + lsof)         pid ↔ remote ip:port, bytes in/out   │
 │   • persist (FSEvents + snapshots)   LaunchAgents/Daemons, login items,   │
 │                                      crontab, shell rc files, TCC.db diff │
 │   • inventory (periodic)             installed IDE extensions, MCP config │
 │                                                                           │
 │  v2 (signed .app + system extension, Swift)                               │
 │   • es-native (EndpointSecurity.framework, muted to sensitive paths)      │
 │   • ne (NEFilterDataProvider: per-flow, hostname/SNI, exact process)      │
 └───────────────┬───────────────────────────────────────────────────────────┘
                 │  NDJSON `lk_schema::Event` (in-proc channel for v1,
                 │  unix socket /var/run/leakky.sock for v2 Swift sensors)
                 ▼
 ┌────────────────────────── leakky daemon (Rust) ───────────────────────┐
 │  1. Normalizer      sensor-specific → `Event`                             │
 │  2. Pre-filter      drop noise early (system paths, own pid, Apple bins)  │
 │  3. Attribution     ProcessTable: pid → exe → app bundle → extension      │
 │  4. Detectors       a) Rules (YAML)   b) Baselines   c) Correlator        │
 │  5. Scoring         per-actor risk score with decay                       │
 │  6. Sinks           SQLite store · macOS notification · web UI (SSE)      │
 └───────────────┬───────────────────────────────────────────────────────────┘
                 ▼
   http://127.0.0.1:7878  (token-protected local dashboard)
```

### Crate layout

| Crate | Responsibility |
|---|---|
| `lk-schema` | Canonical event / actor / alert types. Zero logic. Shared contract with Swift sensors (JSON). |
| `lk-sensors` | `Sensor` trait + `EsloggerSensor`, `NetPollSensor`, `PersistenceSensor`, `InventorySensor`. |
| `lk-engine` | `ProcessTable` (attribution), rules engine, baselines, correlator, scoring. Pure, no I/O → easy to unit test with recorded event fixtures. |
| `lk-store` | SQLite (WAL) persistence, migrations, retention. |
| `leakky` | Binary: CLI (`run`, `doctor`, `replay`, `rules check`), pipeline wiring, web UI. |
| `sensors-swift/` | v2 system extension (ES + NE) emitting the same schema. Not built in v1. |

---

## 4. Sensors in detail

### 4.1 `es` — Endpoint Security via `eslogger` (v1 workhorse)

`/usr/bin/eslogger` (macOS 13+) is Apple's own ES client. Running it as root gives us
real ES events **without** the `com.apple.developer.endpoint-security.client`
entitlement. Requirements: root, and the *responsible process* (Terminal / iTerm / the
launchd daemon) must have **Full Disk Access**.

Subscribed events (v1):

| Event | Why |
|---|---|
| `exec`, `fork`, `exit` | Process tree, attribution, suspicious spawns (`curl`, `nc`, `base64`, `osascript`, `security`) |
| `open` | Sensitive file access (filtered hard in pre-filter – this is the firehose) |
| `rename`, `unlink`, `create`, `write`(opt-in) | Tampering with dotfiles, dropped payloads |
| `tcc_modify` | Permission grants/revocations (T5) |
| `btm_launch_item_add` / `_remove` | Persistence via Background Task Management (T4) |
| `get_task`, `get_task_read`, `remote_thread_create`, `proc_check` | Injection / memory inspection (T6) |
| `uipc_connect`, `xpc_connect` | Talking to sensitive local services (ssh-agent, keychain helpers) |
| `sudo`, `su`, `authorization_petition` | Privilege escalation attempts by tooling |
| `xp_malware_detected` | Free signal from XProtect |
| `screensharing_attach`, `cs_invalidated` | Misc high-signal |

**Volume control.** `open` can exceed 10k events/s during builds. eslogger has no path
filter, so the pre-filter must reject in O(1)-ish:
1. Drop by actor exe prefix: `/System/`, `/usr/libexec/`, `/usr/sbin/` (configurable allowlist of Apple daemons).
2. Drop our own pid tree and eslogger itself.
3. Keep `open` only if path matches the **sensitive-path trie** (compiled from rules) or
   the actor is "under watch" (new/unknown binary, recently flagged).
4. Parse lazily: peek at `event_type` + path with a fast scan before full `serde_json`.

If sustained CPU exceeds budget, `es` sensor degrades by unsubscribing `open` and raising
a `SensorDegraded` health event (visible in UI). v2 native ES fixes this properly with
`es_mute_path` + inverted muting (kernel-side filtering to only sensitive paths).

### 4.2 `net` — network attribution without a Network Extension

ES has no network events. v1 approximates:
- `nettop -P -L 1 -J bytes_in,bytes_out -x` every 2 s → per-process byte deltas.
- `lsof -nP -iTCP -iUDP -FpcnPT` every 2 s → pid ↔ (local, remote, state).
- Reverse DNS + a small local DNS cache built from `mDNSResponder` unified-log entries
  where available → best-effort hostname.

- `nettop` runs through `script(1)`, which gives it a terminal: into a pipe it saves up 16 KB, so
  sizes arrived up to half a minute late. They're held 1.7 s so the connection is reported first.
  nettop's sizes appear to include packets sent again, so they can be a little high.
- `tcpdump --immediate-mode -k` on SYN/FIN/RST packets (`flows.rs`) → TCP connections too short
  for the polls, with the process macOS names and the bytes sent (from the sequence numbers).
  Immediate mode matters: the process is looked up when the packet is read, so batched packets of
  a program that has already exited have no name. A connection counts once answered. It's reported
  about 1 s late, with its real time, so the reads that led to it come first; its size about 2.5 s
  after it closes, and only if nettop didn't report it. No name means no event, never a guess.

**Known gaps:** short QUIC and other UDP exchanges are missed; hostnames come from `names` (4.3b)
and may be unknown. v2 `NEFilterDataProvider` closes
all three (gets `remoteHostname`, exact audit token, every flow).

### 4.3 `persist` — persistence & permissions state

FSEvents watch + periodic snapshot diff of:
`~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`,
`~/Library/Application Support/com.apple.backgroundtaskmanagementagent`, `crontab -l`,
shell rc files (`~/.zshrc`, `~/.zprofile`, `~/.bash_profile`), `~/.ssh/authorized_keys`,
`~/.ssh/config`, `~/.gitconfig` (hooks/credential helpers), `~/.npmrc`, user & system
`TCC.db` (read-only snapshot diff; needs FDA).

### 4.3b `names` — website names for addresses (local, passive)

Leakky makes no network requests, so it can't do reverse DNS. `tcpdump -n -i pktap,all` (all
interfaces, incl. VPN tunnels) reads only (1) DNS answers (`udp src port 53`, `-vv` for the
question name) and (2) the SNI of TLS ClientHellos to port 443 (BPF-filtered to handshake
records). Results are `HostnameSeen` events that fill an in-memory IP → name cache (20 k entries,
6 h TTL; a TLS name beats a DNS answer), used to set `remote_host` on `NetConnection` events.
Never stored on their own. Baselines stay keyed by IP block (not names), and web browsers are
learned but get no "new site" notes, so no browsing history accumulates in the database.

### 4.4 `inventory` — what's installed

Every 10 min + on change: enumerate IDE extensions (`~/.vscode/extensions`,
`~/.cursor/extensions`, `~/.windsurf/extensions`, JetBrains plugins), MCP server configs
(`~/.claude.json`, `.mcp.json` in repos, `~/.cursor/mcp.json`, `~/.codex/config.toml`),
browser extensions (optional). Feeds attribution and the "new extension installed" rule.

---

## 5. Attribution (the hard, important part)

Users care about *"which extension did this"*, not *"pid 48122 did this"*.

### 5.1 Process table
Built from `exec`/`fork`/`exit` events, seeded at startup from `ps -axo pid,ppid,...`.
Each `ProcessInfo` stores: pid, ppid, **responsible pid** (ES `responsible_audit_token`
— critical, because XPC/launchd breaks the ppid chain), exe path, args, cwd, signing id,
team id, `is_platform_binary`, start time. Pid reuse handled by keying on
(pid, pidversion) from the audit token.

### 5.2 Actor resolution (walk up the tree, first match wins)

```
Actor = first match walking from the process toward the root:
  1. MCP server     : process whose exec matches a command in a known MCP config
  2. IDE extension  : see 5.3
  3. AI agent CLI   : exe/args match claude, codex, aider, gemini, … (rules/actors.yaml)
  4. App bundle     : nearest ancestor inside *.app → bundle id + team id
  5. Binary         : exe path + signing id (fallback)
```

Each event carries the **full chain**, e.g.
`curl ← zsh ← node(claude) ← iTerm2.app`, so a rule can match "any descendant of an AI
agent" while the UI shows the most specific actor.

### 5.3 Per-extension attribution for VS Code-family IDEs
All extensions share one *extension host* process (`Code Helper (Plugin)` /
`Cursor Helper (Plugin)` running node). Strategy, in decreasing confidence:

| Confidence | Signal |
|---|---|
| **High** | Child process whose exe or args live under `<ext-dir>/<publisher.name-version>/` (language servers, bundled binaries) |
| **High** | Child process whose cwd is inside an extension dir |
| **Medium** | Extension host `open`s a file inside an extension dir immediately before the event (module load / lazy activation window ≤ 2 s) |
| **Low** | Extension recently installed/updated + event is novel for the host baseline |
| **None** | Shared extension-host activity → actor = `ExtensionHost(ide)` with candidate list |

We never present low-confidence attribution as fact; `Attribution.confidence` is part
of the schema and shown in the UI. v2 can improve this by optionally shipping an
instrumentation extension (opt-in) that reports activations — out of scope for now.

---

## 6. Detection

Three layers, all producing `Finding`s that roll up into `Alert`s.

### 6.1 Rules (`rules/*.yaml`)
Declarative, hot-reloadable, unit-testable against fixture events.

```yaml
- id: LK-FILE-001
  title: Non-owner process read SSH private key
  severity: high
  when:
    kind: file_open
    path_glob: ["~/.ssh/id_*", "!~/.ssh/*.pub"]
  unless:
    actor_exe: [/usr/bin/ssh, /usr/bin/ssh-add, /usr/bin/git, /usr/libexec/ssh-*]
  tags: [credential-access, T1, T2]
```

Rule match fields: `kind`, `path_glob`, `exe_glob`, `args_regex`, `actor_kind`
(`ide_extension|ai_agent|mcp_server|app|binary`), `ancestor_kind`, `signed`/`team_id`,
`tcc_service`, `remote_port`, `remote_is_new`. `unless` uses the same fields.

### 6.2 Baselines (anomaly)
Per actor (keyed by stable identity: bundle id / extension id / signing id — *not* pid):
- set of remote endpoints (host or /24 + ASN), set of child exe names, set of sensitive
  path classes touched, typical bytes-out/hour.
- **Learning window**: 7 days (configurable). During learning, novelty → `info` only.
- After learning: new endpoint → `low`; new endpoint *and* sensitive read in same
  window → handled by correlator.
- Baseline resets automatically when the actor's version/signature changes
  (extension update = classic supply-chain moment → explicit `medium` "behavior changed
  after update" finding).

### 6.3 Correlator (multi-event sequences) — the exfil detector
Sliding windows per actor tree:

| ID | Sequence | Severity |
|---|---|---|
| LK-SEQ-001 | sensitive `file_open` → outbound bytes > N to **new** endpoint within 30 s | **critical** |
| LK-SEQ-002 | sensitive read → exec of `curl`/`nc`/`scp`/`python -c` with network args | high |
| LK-SEQ-003 | download (new endpoint) → `chmod +x`/exec of file in `/tmp` or `~/Library/*` | high |
| LK-SEQ-004 | write to persistence location → exec of that payload | high |
| LK-SEQ-005 | `security find-*-password` / Keychain DB open → network egress | critical |

### 6.3b Decoys

A decoy is a fake secret the user planted and nothing has a reason to open. The engine gets the exact
paths (`Engine::set_decoys`) and turns any open of one, by anything but Apple's own services, into
LK-DECOY-001 (**critical**). It replaces the file rules for that event, so there is one alert, and it
arms LK-SEQ-001. The path is in the stored event only: not in the finding's text, the log or the
notification. `leakky replay --decoys FILE` tests this offline.

`leakky decoys` (`crates/leakky/src/decoys.rs`) plants them. The root command keeps `decoys.json` (0600,
in the data folder) and never writes in a home folder; a helper process drops to the user first, then
creates the file (`O_EXCL|O_NOFOLLOW`) or deletes it if its contents are still what was planted. The
daemon checks the list for changes every 10 s. File events by `leakky decoys` itself are ignored.

The dashboard's **Decoys** tab does the same through the daemon (`Decoys` / `DecoysResult` on the
channel in §8). Even listing them needs a sign-in from the last 15 minutes. The dashboard checks the
session, and the daemon separately checks that it issued a sign-in that recently, so a bug in the web
server alone can't reveal or change decoys. The page never gets their contents.

### 6.4 Scoring
`risk(actor) = Σ severity_weight(finding) · e^(−Δt/τ)`, τ = 24 h. Drives the
dashboard ordering and the "notify" threshold (default: any `high`+ alert notifies
immediately; `medium` batched hourly; `low/info` UI only).

---

## 7. Data model & storage

SQLite in WAL mode at `/Library/Application Support/Leakky/leakky.db`
(root:wheel, 0600). See `crates/lk-store/migrations/001_init.sql`.

| Table | Content | Retention |
|---|---|---|
| `events` | Only events behind a finding above "info" (plus sensor-health changes); unflagged activity is checked live and never stored | as long as their most serious finding |
| `actors` | Stable actor identities + first/last seen + metadata | forever |
| `baselines` | Per-actor learned sets (JSON) | forever (versioned) |
| `findings` | Detector outputs, FK → events | info 30 d · low/medium 90 d · high/critical 365 d |
| `alerts` | Grouped findings, status (open/ack/muted) | 1 year |
| `endpoints` | Remote endpoint dictionary (ip, host, asn, first_seen) | forever |
| `inventory` | Installed extensions / MCP servers snapshots | forever |

**Privacy of our own data:** the DB contains a map of the user's secrets locations and
command lines (which may include tokens in args). Mitigations: 0600 root-only file;
args redaction (regex for common token shapes: `ghp_`, `sk-`, `AKIA`, JWTs,
`--password=`) **before** storage; never log file *contents*, only paths.

---

## 8. Web UI & local API

- Bound to `127.0.0.1:7878` **only**.
- **Auth required** even on localhost: every local process (including the malicious
  extension we're hunting) can reach localhost. A random 256-bit token is generated at
  first start, stored in `/Library/Application Support/Leakky/ui.token` (0600,
  **root-only**: the token can dismiss/mute alerts, and a console-user-owned copy is
  readable by exactly the code we watch). `sudo leakky ui` gets a one-time nonce
  over a root-only Unix socket in the data dir (`control.sock`, peer must be uid 0), so
  nothing secret is ever sent over TCP to whoever listens on the port. Before it opens
  the browser, it checks (lsof) that the only listener on the port is the daemon's pid. A
  daemon that can't bind its port names the program holding it and retries every 30 s.
  The page trades the nonce for a session id kept in localStorage and sent as
  `X-Leakky-Session`. It is not a cookie, because 127.0.0.1 cookies are sent to every
  port. Sessions last 7 days; muting requires one created in the last 15 minutes. Host
  header + Origin checks block DNS rebinding.
- Mutes have an end date (1/7/30 days, or explicitly none); every status change goes
  to the append-only `alert_audit` table, shown as "Change history".
- Sensor health: each sensor sends a `SensorHealth` heartbeat every 30 s (inventory:
  5 min) with `ok` / `degraded` and a reason (e.g. >5 % of eslogger records unreadable).
  Silence for 3× the interval, or a dead sensor task, also counts. Any of these shows
  "Leakky is partly blind" instead of an all-clear.
- Read-only API: `/api/health`, `/api/rules`, `/api/summary`, `/api/timeline`, `/api/alerts`,
  `/api/alerts/{id}`, `/api/actors`, `/api/kinds`, `/api/notes`, `/api/events`,
  `/api/events/{id}`, `/api/audit`. The only writes are alert status changes.
- Pages (each has its own `#/…` address): **Home** (one answer: does anything need you?) ·
  **Alerts** (list beside the chosen alert's story and step picture; To check, Muted, Done) ·
  **Apps** (what each program did) · **Activity** (day by day; charts and the full log under
  Technical details) · **Settings** (theme, privacy blur, sensor health, change history).
- The UI is plain HTML, CSS and scripts embedded in the binary (`crates/leakky/ui/`), with no
  build step. Names, paths and commands come from programs we don't trust, so the scripts only
  ever set text, never HTML; a test enforces it.
- Home never says "All quiet" while a sensor is failing or the daemon isn't answering, and open
  alerts stay listed however old they are.
- Step pictures are drawn only when the program shown is the one that acted. Changes noticed by
  comparing settings (add-ons, permissions, some startup items) are credited to whoever reported
  them, so they stay sentences.
- "Hide private details" blurs text on the page for screenshots. It isn't a security control.
- `crates/leakky/tests/ui/` checks every page in a real browser against the bundled scenarios.

Notifications (`notify.rs`, `macos/app/Notify.swift`): a root process can't post to the user's
Notification Centre, so the daemon has the console user's session (`launchctl asuser` + `sudo -u`)
open an invisible second copy of Leakky.app, which posts one with `UNUserNotificationCenter` and
quits. A click opens Leakky at that alert.
- The app answers "posted", or why not. If macOS doesn't allow it, nothing pops up: the reason is
  logged and the app's window says so, with a button to allow it. Only where there is no Leakky.app
  owned by root does `osascript` show the notification; macOS credits that to Script Editor, so a
  click there can't open the alert.
- The app is started through `open`: a direct child would share the daemon's Full Disk Access. It
  must belong to root, so a stand-in in `/Applications` can't swallow alerts.
- Default: new **critical** alerts only (`--notify critical|high|off`). Only `new_alert`, or
  another decoy opened by the same program, and never muted ones; at most 3 per 10 minutes, the rest summed up as "N more"; with nobody at
  the screen they're held and summed up at the next login.
- Opened decoys don't count towards that limit, nor wait for it: otherwise a program could cause
  three other alerts, then open a decoy unnoticed. Their own limits per 10 minutes: 3 for one
  program, 10 in all.
- All text travels as data (`argv` for the app, stdin for `osascript`), never as script source (names are attacker-
  influenced). Title and program name only, no paths (lock-screen privacy).

---

## 9. Privilege & process model

```
launchd (system domain)
 └─ leakky run              (root; needs FDA for eslogger + TCC.db; no HTTP)
     ├─ eslogger …             (root, child; restarted with backoff if it dies)
     ├─ nettop / lsof          (short-lived, polled)
     └─ leakky dashboard    (child, runs as _leakky: web server on 127.0.0.1)
          ▲ stdin/stdout JSON lines: Init, Nonce, Live ▶ / ◀ Ready, BindFailed, SetStatus, Decoys
```

- **Privilege separation.** The web server never runs as root. The
  daemon starts the same binary as `leakky dashboard` under the hidden, password-less
  `_leakky` account (created by install.sh), with supplementary groups dropped and an
  empty environment. The data dir is root:_leakky 0750. The DB and its -wal/-shm
  files are root:_leakky 0640, read through a read-only SQLite connection. Everything
  else in the data dir (token, snapshots, run state, raw samples, control socket) stays
  root-only 0600. The dashboard's only ways to change anything are `Decoys` (§6.3b) and `SetStatus` over the
  pipe; the daemon re-validates it (status, ≤ 1000 ids, ≤ 3650 days, client label
  sanitised, 64 KB line cap), applies it and audits it. The daemon restarts a dashboard
  that dies, and names whoever holds the port when it can't bind (lsof needs root).
- **Whose activity.** By default only the user logged in at the
  screen (owner of /dev/console; follows fast user switching): their home for the
  persistence/inventory scans, their processes for events. System and root processes
  (uid < 501) are always watched. `--all-users` watches everyone. Snapshot entries for
  homes out of scope are carried over unchanged, so a change of scope never shows up as
  added or removed items.

- Trusted paths: `leakky run` (root) refuses to start unless its own binary, the rules
  directory/files and the data directory are root-owned and not group/other-writable all
  the way up; files are written with `O_NOFOLLOW` + rename, never chowned. Installed
  layout: `/usr/local/libexec/leakky/leakky`, rules and data in
  `/Library/Application Support/Leakky/` (data 0700).
- v1 dev mode: `./start.sh` installs those copies and runs in the foreground from a
  terminal that has Full Disk Access.
- v1 service mode: `./install.sh` → launchd daemon (`launchd/dev.leakky.daemon.plist`);
  the `leakky` binary itself is granted FDA in System Settings.
- `leakky doctor` checks: macOS ≥ 13, root, eslogger present, FDA (probe read of
  `/Library/Application Support/com.apple.TCC/TCC.db`), SIP status, disk space.
- Self-integrity (best effort): rules LK-SELF-001/004 alert on create/rename/unlink/
  write-open of our binary, rules, data dir or plist by any other process. Root can kill
  us, but `run-state.json` (alive every minute, clean-stop reason) makes the next start
  report the gap: LK-SELF-002 (no clean stop) or LK-SELF-003 (stopped, with duration).
- Event loss: gaps in eslogger's `global_seq_num` are counted. About 6 % is normal
  background (measured on macOS 26.5); much more than that is reported as degraded
  sensor health.
- Storage budget (`run.rs`, `Store::enforce_budget`): database + WAL stay under 60 MB. Every
  minute, above 45 MB records are removed least serious first (events nothing points to, then
  findings from info up to critical, oldest first, each with its evidence) down to 40 MB; alerts, audit and baselines are never deleted for
  space. New databases use `auto_vacuum = INCREMENTAL` (an older one is converted once with a
  full `VACUUM`), so freed pages go back to the disk without a rewrite; `journal_size_limit`
  keeps the WAL at 4 MB. Above 55 MB only events behind findings are stored until the next trim.
- Daily clean-up (`cleanup.rs`): prune by retention (findings by severity as above; events
  nothing points to; alerts 1 y), then `VACUUM` so freed pages return to the disk (deleting alone
  never shrinks a SQLite file). Prefers 02:00–06:00 local, runs at the latest every 36 h and at
  most hourly when storage is low; skips the shrink unless one database-size of disk is free;
  the last run time survives restarts (`run-state.json`).
- Bounded under attack: correlator windows (pruned every 1024 events, max 50 k), SEQ-004
  payloads (10 k), baselines (20 k actors, least recently seen evicted; 2 k features per
  set). Low disk (< 2 GB free) or a DB over 8 GB switches to storing only events behind
  findings. Store errors never stop the daemon; both show as "partly blind".
- Code: `#![forbid(unsafe_code)]` in every crate except `lk-sensors`, whose only
  `unsafe` is in `euid` (geteuid) and `drop_privileges` (setgroups/setgid/setuid). Release builds keep overflow checks, and installs build with
  `--locked`. YAML is parsed by `serde-saphyr` (pure Rust, no `unsafe`), not the
  unmaintained `unsafe-libyaml`.
- Tests: deterministic fuzz-style tests for every parser that reads input local
  programs can influence; a redaction property test; a `rules check` policy that each
  rule has a `match` test and at least as many `no_match` tests as `unless`
  exceptions; and a test that fixtures, rules and docs contain no real machine data.
- Sensors never block on attacker-planted inputs: config reads skip iCloud placeholders,
  FIFOs and files over 64 MB, and nettop lines are parsed from the right (process
  names may contain commas).

- Log: launchd appends the daemon's output to `/Library/Logs/Leakky/leakky.log`. Once a minute the
  daemon empties it if it's over 10 MB, keeping the last 1 MB as `leakky.log.1`. It only does so
  when its own error output is that very file.

### 9.1 The Mac app and installer (`macos/`)

`Leakky.app` (Swift, AppKit, WKWebView) is a menu bar icon and a window around the dashboard. It
runs as the user, has no special rights and is not a sensor: quitting it stops nothing.

- **Is it really Leakky's page?** Another program could take the port while the dashboard is down.
  Before loading the page, and before every refresh, the app checks that all listeners on the port
  run as `_leakky` (`netstat` + `proc_pidinfo`). In the app the page never refreshes on a timer of
  its own; the app calls `appTick()` after the check (every 5 s, or 30 s with the window closed).
  Clicks in between aren't checked, so an impostor could get requests for up to about 5 s while the
  window is open (30 s closed).
- **Old news.** With no answer for 90 s the menu bar says so instead of repeating the last status.
- **Admin rights.** Four fixed commands run through macOS's own password prompt: sign in, start,
  uninstall, uninstall and delete data. Nothing from the page or user goes into them, and the app
  refuses a file that anyone but root could change. The app clears its environment at launch, and
  every root script starts with `bash -p`, so `BASH_ENV` can't bring in other code.
- **Page → app** messages are names only: sign in, open Full Disk Access settings, show `leakky` in
  Finder. Navigation away from the dashboard is refused.
- **Sessions** live in the dashboard's memory, so a restart signs everyone out. They aren't saved
  on the server side: that would be one more thing to steal.
- **Installer.** `build-pkg.sh` makes one unsigned `.pkg` of two parts: the monitor
  (`/usr/local/libexec/leakky`, set up by `pkg/scripts/`) and the app.
- Tests: `macos/test.sh` (a self-checking build of the app), `macos/test-scripts.sh`.

---

## 10. v2 — signed app (later)

| Piece | Tech | Replaces |
|---|---|---|
| `Leakky.app` (exists, see 9.1; signed) | AppKit | — |
| `LeakkyES.systemextension` | EndpointSecurity.framework, `es_mute_path` inverted to sensitive paths, AUTH events available for future blocking | `eslogger` subprocess |
| `LeakkyNE.systemextension` | `NEFilterDataProvider` (filter-only, `.allow` everything in v2 = monitor mode) | nettop/lsof polling |
| Core | same Rust daemon, now a launchd daemon inside the app bundle | — |

Swift sensors are deliberately **thin**: emit `lk_schema::Event` JSON over the unix
socket, no logic. All detection stays in Rust so v1 and v2 behave identically and the
same fixtures test both. Requires: Apple Developer Program, ES entitlement request,
Network Extension entitlement, notarization.

---

## 11. Testing strategy

- **Fixtures**: `fixtures/*.ndjson` — recorded real eslogger output, scrubbed.
  `leakky replay fixtures/x.ndjson` runs the full engine offline → deterministic.
- **Rule unit tests**: each rule ships with positive + negative fixture events
  (`leakky rules check`).
- **Attack simulations** (`scripts/simulate/`): harmless scripts that mimic T1–T7
  (read a decoy `~/.ssh/id_decoy`, `curl` to `example.com`, drop a LaunchAgent in a temp
  label) — used as an end-to-end smoke test.
- **Perf**: replay a recorded `xcodebuild` / `npm install` firehose and assert CPU/RSS.
- **Bug-report traces**: `leakky export` (`crates/leakky/src/export.rs`) turns a recording
  or an alert's stored evidence into `Event` NDJSON that `replay` runs. It scrubs every
  string generically (walking the serialized event, so new fields are covered): storage
  redaction, user/full/Mac names, emails, website names and IPs (consistent mapping;
  IPv4 keeps its /24 so baselines behave the same), personal path components under
  `/Users/*`, `~/` and `/Volumes/*` and in relative paths within commands (dot-folders, `Library`, standard folders, `node_modules` contents kept,
  since rules and attribution depend on them), and timestamps rebased to 2025-01-01.
  Output is stdout only, so a root run writes no file. A test checks that the exported
  fixture replays to the same (rule, actor) findings.

---

## 11b. Linux

Being built; not in a release yet. The engine, store, dashboard and rules are
the same. What differs is in `lk-sensors`:

- `platform/` has the paths, accounts and system calls that differ.
- The `kernel` sensor (`src/kernel.rs`) replaces `es`. A small eBPF program
  (`bpf/leakky.bpf.c`) reports programs starting and ending, and files opened,
  created, renamed and deleted. It only watches. Reads under `/usr`, `/proc`,
  `/sys` and `/snap` are left out in the kernel. Opening another program's
  memory or environment is reported separately, however it's done. A delete, rename or link counts
  only once the kernel says it worked. Records that don't fit in the 8 MB
  buffer are counted, and health then shows the sensor as degraded.
- The `net` sensor is part of the same program. TCP connections are reported
  once they're open, or at the first data sent for those Leakky didn't see
  opening (older ones, and ones from outside). UDP has no connections: a new
  destination, or the same after a minute of silence, counts as one. Sizes are
  added up per program in the kernel and read every second, and when the
  program ends. Traffic within the computer, and questions to its own DNS
  servers, aren't reported.
- The `names` sensor (`src/packets.rs`) gets copies of DNS answers and the
  first packet of secure connections from the kernel, filtered there. Network
  events wait 1 to 2 s so that the name is known, and keep their real time.
- Needs kernel 5.17+ with BTF, and root.
- Rules: `default.yaml` is shared, `macos.yaml` and `linux.yaml` have the rest.
  All are always loaded, so recordings replay the same on either system.

Not there yet: start-up item snapshots, desktop notifications,
hiding names in `export`, an installer. Programs in containers are seen, but by
the paths inside their container. Ping and other raw traffic isn't counted.

---

## 12. Milestones

| M | Deliverable | Exit criteria |
|---|---|---|
| **M0** | Design + skeleton (this) | `cargo build` passes, `leakky doctor` works |
| **M1** | `es` sensor + normalizer + process table + `replay` | Live process tree with app attribution printed to console |
| **M2** | Rules engine + default rules + SQLite store | T2/T4/T5 simulations produce alerts |
| **M3** | `net` sensor + correlator + baselines | T1 simulation (read decoy key → curl) produces critical alert |
| **M4** | Web UI + notifications + launchd install | Usable daily; < 3 % CPU over a workday |
| **M5** | Extension/MCP attribution + inventory | Findings name the extension/MCP server with confidence |
| **M6** | v2 Swift sensors (needs Apple entitlements) | Feature parity, hostnames, no polling gaps |

---

## 13. Open questions

1. **Default sensitive-path list** — what's specific to your setup? (company repos path,
   VPN configs, password manager vaults, `.kube/config`, GCP/Azure creds…)
2. **Notification noise tolerance** — is "high = immediate, medium = hourly digest" right?
3. **Retention** — 7 days of raw events (~0.5–2 GB est.) OK?
4. **Should the daemon also inventory browser extensions?** (Chrome/Arc/Brave profiles)
5. **Allowlisting UX** — mute per (actor, rule) from the UI, stored in `rules/local.yaml`?
