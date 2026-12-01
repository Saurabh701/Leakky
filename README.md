# Leakky

**See what your AI coding tools, editor add-ons and install scripts actually do on your Mac.**

Leakky is a local-only macOS monitor. It watches AI coding assistants, code
editors and their extensions, MCP servers and package install scripts. It
alerts you when one of them reads your passwords, keys or private files, sends
data somewhere new, takes control of another program, or sets itself up to run
in the background.

- **Watch-only.** It alerts and logs; it never blocks, kills or deletes anything.
- **Fully local.** No cloud, no telemetry, no LLM. Nothing it records leaves your Mac.
- **Knows who did it.** Activity is credited to the extension, agent or MCP
  server behind it, with an honest confidence level when it can't be sure.
- **Plain language.** Every alert says what happened, why it could matter,
  when it's usually fine, and what to do.
- **No special Apple entitlement.** It runs on a stock Mac with SIP on, using
  Apple's own `eslogger`.

> **Status:** early (v0.1). All v1 sensors, the detection engine and the
> dashboard work, and it has been run daily on macOS 26.5 (Apple silicon).
> Desktop notifications and signed releases aren't done yet. Expect rough
> edges; please report them.

---

## Why

Code you invite onto your machine runs **as you**: an editor extension, an
`npm install` script, an MCP server, or an AI agent running shell commands
for you. It can read `~/.ssh`, your cloud credentials, browser cookies and
`.env` files, and upload them, without any of it looking like "malware" to
an antivirus. Leakky watches for exactly those behaviours and tells you
which tool was responsible.

## What it catches

| Area | Examples |
|---|---|
| Credential access | SSH keys, cloud logins (AWS, Google Cloud, Azure, Kubernetes), browser cookies and saved logins, the Keychain, AI tools' own login tokens, `.env` files, package-registry tokens |
| Data leaving | A secret read followed by an upload to a server the program never used before; `curl`/`nc` uploads started by dev tools; download-and-run (`curl … \| sh`) |
| Persistence | New LaunchAgents/LaunchDaemons, background items, changes to shell startup files and `authorized_keys` |
| Tampering | Code injection (`DYLD_INSERT_LIBRARIES`, task ports), reading another process's memory, code-signature changes, privacy-permission (TCC) grants |
| Supply chain | New or updated editor extensions and MCP servers, and behaviour that changes right after an update |
| Self-protection | Its own files changed, monitoring gaps, dropped events |

There are 29 YAML rules (each with built-in tests), 5 multi-step sequence
detections, and per-program baselines that learn what's normal over the first
7 days.

## How it works

```
 eslogger (Endpoint Security) ─┐
 lsof + nettop (network)  ─────┤   ┌───────────────────────── root daemon ──────────────────────────┐
 snapshot diffs (persistence) ─┼──▶│ normalize → attribute → rules / sequences / baselines → SQLite │
 inventory (extensions, MCP) ──┘   └────────────────────────────────┬───────────────────────────────┘
                                                                    │ read-only + narrow request pipe
                                                  dashboard on 127.0.0.1 (runs as `_leakky`, not root)
```

The engine is pure Rust with no I/O, so recorded activity replays
deterministically (`leakky replay`). The full design is in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Install

**Requirements:** macOS 13 or later, admin rights, and Rust from
[rustup](https://rustup.rs). There are no prebuilt binaries yet.

```sh
git clone https://github.com/Saurabh701/Leakky.git
cd Leakky
./install.sh            # build, install, and run in the background at every boot
```

`install.sh` builds with `--locked` and installs root-owned copies: the program
in `/usr/local/libexec/leakky/`, and rules and data in
`/Library/Application Support/Leakky/`. It creates the hidden `_leakky`
account the dashboard runs as, and walks you through the one manual step: giving
**Full Disk Access** to the `leakky` program itself in System Settings.

Then open the dashboard:

```sh
sudo leakky ui
```

Other ways to run it:

```sh
./start.sh                  # foreground: run until Ctrl-C (your terminal needs Full Disk Access)
./install.sh --uninstall    # stop and remove (keeps your data)
leakky doctor            # what this Mac is missing
```

> macOS ties the Full Disk Access permission to the exact build. After an
> update that changes the program, switch it off and on again in System Settings.

## The dashboard

`sudo leakky ui` opens `http://127.0.0.1:7878` with a one-time sign-in link.

- A one-line verdict, then **Needs your attention**, most important first.
- Each alert answers *What happened*, *Why this could matter*, *It's usually
  fine if* and *What to do*, then asks **Did you expect this?**:
  - **Yes, I expected it** hides the alert until it happens again.
  - **It's normal for…** mutes that kind of alert for that program, for 1, 7 or 30 days or with no end date.
  - **No / not sure** shows next steps and copies a summary you can send to someone who can help.
- A **Change history** of every dismiss and mute, which can't be edited.
- A **"Leakky is partly blind"** warning instead of a false all-clear when
  part of it stops working.
- The full activity log, for technical people.

## Security model

Leakky runs as root and holds a map of where your secrets live, so its own
security matters as much as what it detects. See [`SECURITY.md`](SECURITY.md)
for how to report issues.

- **Root runs only root-owned code and rules.** `leakky run` refuses to
  start if the program, rules or data directory can be changed by anyone else.
  Files are written without following symlinks.
- **The web server never runs as root.** The dashboard is a separate process
  running as the hidden, password-less `_leakky` account. It can read the
  database and nothing else, and it changes alerts only by asking the daemon,
  which re-validates every request.
- **Signing in takes your password.** The one-time link comes over a root-only
  local socket, never over the network port. Leakky checks that the program
  on the port really is its own dashboard. Sessions are not cookies (browsers
  share 127.0.0.1 cookies across ports). Muting needs a sign-in from the last 15 minutes.
- **Tamper evidence.** Every dismiss and mute is in an append-only audit log,
  mutes expire, gaps in monitoring are reported at the next start, and changes
  to Leakky's own files raise an alert.
- **Hard to blind.** Health heartbeats for every sensor; dropped-event
  detection; bounded memory and disk under floods; database errors never stop
  monitoring; hostile inputs (FIFOs, huge files, iCloud placeholders, odd
  process names) are handled safely.
- **Your data stays private.** The database is root-only. Tokens and passwords
  in command lines are redacted before storage, and file contents are never
  read. By default only **the user logged in at the screen** is watched
  (`--all-users` changes that; use it only with the other users' knowledge).
- **Code.** `unsafe` is forbidden everywhere except two small privilege functions, release builds keep
  overflow checks, dependencies are audited, and fuzz-style tests cover every
  parser that reads input other programs can influence.

### What it can't do

It is a tripwire, not a guarantee. Something that already has root can stop
it (Leakky reports the gap next time it starts). It sees where data goes and
how much, not what's inside. Activity hidden inside Apple's own tools, or
very short connections (under about 2 seconds), can be missed. Rules are public,
so a determined attacker can try to work around them.

## Development

```sh
cargo build
cargo test                                   # ~100 tests, no root needed
cargo run -p leakky -- rules check        # validate rules and run their inline tests
cargo run -p leakky -- replay fixtures/sample.ndjson   # full engine, offline
```

`replay` prints each finding with its attribution chain:

```
 +11.000s  CRITICAL  LK-SEQ-001   Sensitive read followed by upload to new endpoint
           actor  agent:claude-code  (confidence high)
           chain  curl ← agent:claude-code ← zsh ← app:com.googlecode.iterm2
```

To browse a replay in the dashboard without the daemon:

```sh
cargo run -p leakky -- replay fixtures/sample.ndjson --db /tmp/sample.db
cargo run -p leakky -- ui --serve --db /tmp/sample.db
```

### Writing rules

Rules are YAML (field reference at the top of
[`crates/lk-engine/src/rules.rs`](crates/lk-engine/src/rules.rs)). Every rule
needs tests: at least one `expect: match`, and at least as many
`expect: no_match` tests as it has `unless` exceptions. `rules check` enforces this.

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

Your own rules go in `rules/local.yaml` (git-ignored).

### Repository layout

| Path | What |
|---|---|
| `crates/lk-schema` | Event, actor and finding types: the JSON contract with the sensors |
| `crates/lk-sensors` | eslogger, network, persistence and inventory sensors; safe file helpers |
| `crates/lk-engine` | Pure logic: process tree and attribution, rules, sequences, baselines, scoring |
| `crates/lk-store` | SQLite (WAL) store, migrations, alert grouping, audit log, redaction |
| `crates/leakky` | The binary: `run`, `ui`, `doctor`, `replay`, `rules check`, and the dashboard |
| `rules/` | Detection rules and how AI agents and editors are recognised |
| `fixtures/` | Replay scenarios and scrubbed real eslogger records |
| `docs/ARCHITECTURE.md` | The design and the decisions behind it |
| `sensors-swift/` | Plan for the v2 signed system extensions (not built) |

## Roadmap

- Desktop notifications
- Signed and notarized releases (stable Full Disk Access across updates)
- Hostnames for network destinations
- v2: Swift Endpoint Security and Network Extension sensors in a signed app

## Contributing

Bug reports, false-positive reports and new rules are very welcome. Please read
[`CONTRIBUTING.md`](CONTRIBUTING.md) first, and **never paste raw logs or
databases into an issue**: they contain your file paths and commands.

## License

[MIT](LICENSE)
