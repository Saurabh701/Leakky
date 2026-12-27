# Leakky

**See what your AI coding tools, editor add-ons and install scripts actually do on your Mac.**

Leakky is a local, watch-only monitor for macOS. It records what programs on your Mac do
and points out the behaviour that matters for developers: something reading your keys,
passwords or private files, sending data somewhere new, tampering with another program,
or setting itself up to run in the background. Where it can, it tells you **which**
AI agent, editor extension, MCP server or install script was responsible.

It gives you **visibility, not protection**: it never blocks anything, and it won't
catch everything. See [what it can't do](#what-it-cant-do).

[![CI](https://github.com/Saurabh701/Leakky/actions/workflows/ci.yml/badge.svg)](https://github.com/Saurabh701/Leakky/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange)
![macOS](https://img.shields.io/badge/macOS-13%2B-lightgrey)
![Status](https://img.shields.io/badge/status-early%20(v0.1)-yellow)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quick start](#quick-start) · [How it works](#how-it-works) · [FAQ](#faq) · [Self-protection](#how-leakky-protects-itself) · [Limits](#what-it-cant-do) · [Roadmap](#roadmap)

![Leakky dashboard: a list of alerts, and one drawn as steps: a fictional editor extension read an SSH key, then sent 3.3 KB to a website](docs/images/dashboard.png)

*The dashboard replaying a bundled test scenario. `evil-pub.helpful-theme` is a fictional extension.*

## Why Leakky?

I use a lot of developer tooling, and all of it runs **with my permissions**. An editor
extension, an `npm install` script, an MCP server, or an AI agent running shell commands can
read `~/.ssh`, cloud credentials, browser cookies and `.env` files, and send them anywhere.
To the operating system that's just "you" doing it, so it usually doesn't stand out. I wanted
to see when it happens, so I built this.

What Leakky tries to do differently:

- **Says who did it.** Activity is credited through the process tree to the extension,
  agent or MCP server behind it. When it can't be sure (VS Code-style editors run all
  extensions in one shared process), it says so instead of guessing.
- **Looks at patterns, not just single events.** "Read a secret, then sent data to a server
  it had never used before" means more than either step alone.
- **Explains alerts in plain language:** what happened, why it could matter, when it's
  usually fine, and what to do.
- **Stays local.** No cloud service, no telemetry, no LLM. What it records stays on your Mac.
- **Needs no special Apple entitlement.** It runs on a stock Mac with SIP on, using Apple's
  own `eslogger`.

## What it looks like

From the bundled test scenarios: a (fictional) VS Code extension's helper reads your SSH
key and uploads it. Leakky credits it to that specific extension, not just "VS Code":

```
 +20.100s  HIGH      LK-FILE-001  A program read your SSH key
           actor  ext:vscode:evil-pub.helpful-theme  (confidence high)
           chain  ext:vscode:evil-pub.helpful-theme ← exthost:vscode
           helper[810] open(Read) /Users/dev/.ssh/id_ed25519

 +23.000s  CRITICAL  LK-SEQ-001   Sensitive read followed by upload to new endpoint
           actor  ext:vscode:evil-pub.helpful-theme  (confidence high)
           chain  ext:vscode:evil-pub.helpful-theme ← exthost:vscode
           helper[810] open(Read) /Users/dev/.ssh/id_ed25519 → 3400 bytes out to new endpoint collector.helpful-theme.dev within 2900 ms
```

In the dashboard the same alert reads:

> **Act now** · **A secret was read, then sent somewhere new on the internet** · evil-pub.helpful-theme · add-on for VS Code
>
> **evil-pub.helpful-theme** → read → **Your SSH key** (`~/.ssh/id_ed25519`) → sent 3.3 KB to, 1 s later → **A website** (`collector.helpful-theme.dev`)
>
> **Why this could matter:** A sensitive file was read and, seconds later, the same program sent data to a server it had never contacted before. This is the classic pattern of data theft.
>
> **It's usually fine if:** You asked a tool or AI assistant to upload something (for example publishing your project).
>
> **Did you expect this?** `Yes, I expected it` · `It's normal for evil-pub.helpful-theme…` · `No / not sure`

Passwords and tokens in command lines are replaced with `[REDACTED]` before anything is stored.
Leakky knows the common ways of typing them, not every one.

## What it looks for

| | |
|---|---|
| 🔑 **Credential access** | SSH keys, cloud logins (AWS, Google Cloud, Azure, Kubernetes), saved logins and cookies of Chrome, Safari, Firefox, Edge, Brave, Arc, Opera and Vivaldi, the Keychain, AI tools' login tokens, `.env` files, package-registry tokens |
| 💰 **Crypto wallets** | Browser wallet extensions (MetaMask, Phantom…), desktop wallets (Exodus, Atomic, Electrum, Ledger Live, Trezor Suite…), Bitcoin/Ethereum keystores, Solana/Sui/Aptos/Foundry keys |
| 🔐 **Password managers & chats** | 1Password, Bitwarden, Enpass and KeePass vaults; Telegram, Discord, Slack, Signal and WhatsApp sessions; Notes and Messages |
| 🕵️ **Info-stealer behaviour** | Code that downloads and runs its payload in memory, scripts hidden in dot-folders, private data zipped up, silent screenshots, Gatekeeper switched off, unidentified apps run from Downloads or disk images |
| 📤 **Data leaving** | A secret read followed by an upload to a new server; `curl`/`nc` uploads by dev tools; `curl … \| sh` |
| 🧷 **Persistence** | New LaunchAgents/LaunchDaemons and background items; changes to shell startup files and `authorized_keys` |
| 💉 **Tampering** | `DYLD_INSERT_LIBRARIES` injection, taking control of another process (task ports), code-signature changes, privacy-permission (TCC) changes |
| 📦 **Supply chain** | New or updated editor extensions and MCP servers, and new behaviour right after an update |
| 🧭 **Attribution** | Process tree plus the "responsible" process, extension and MCP-server pinning, with confidence levels. Each step names the **app** you'd recognise ("Google Chrome", not its helper process) |
| 🌐 **Website names** | Destinations are shown as names like `github.com`, learned locally from the Mac's own DNS answers and from the name an app sends when opening a secure connection. Leakky never sends a lookup of its own |
| 📈 **Learning** | Per-program baselines over the first 7 days; new behaviour after that is pointed out |
| 🖥️ **Dashboard** | Local web page that says first whether anything needs you, then draws each alert as steps (app → SSH key → website). See what each app did and a day-by-day timeline, dismiss or mute with expiry, and check an append-only change history. Light and dark, with a button that blurs private details for screenshots |
| 🔔 **Notifications** | A desktop notification for each new **Act now** alert, even with the dashboard closed (`--notify high` adds Check soon, `--notify off` turns them off). Never for repeats or muted alerts, at most 3 per 10 minutes, and no file paths, since notifications can show on the lock screen |

That's 40 YAML rules (with 104 built-in tests), 5 multi-step sequence detections, and
per-program baselines. The wallet, password-manager, chat and browser-data rules cover **any**
program except the app that owns the data; some older rules (`.env` files, tokens, the Keychain)
only fire for developer tools, to keep noise down.

## Quick start

**Requirements:** macOS 13 or later, admin rights, and Rust 1.89+ from [rustup](https://rustup.rs).
This builds from source, so you can read what you run. For a ready-made download, see [the Mac app](#with-the-mac-app).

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

### With the Mac app

The same monitor, plus a menu bar icon and a window, so you don't need Terminal afterwards.
Apple silicon only. **[Download Leakky.dmg](https://github.com/Saurabh701/Leakky/releases/latest/download/Leakky.dmg)**,
which GitHub builds from this source ([how](.github/workflows/release.yml)), and open **Install Leakky** in it.
Or build the installer yourself (it also needs Apple's Command Line Tools, `xcode-select --install`):

```sh
macos/build-pkg.sh      # prints where it put Leakky-<version>.pkg; open that file
```

1. Go through the installer. It asks for your password and opens Leakky at the end. The package
   isn't signed, so macOS blocks a downloaded copy at first. Choose **Done** (that only closes the
   message), then **Open Anyway** near the bottom of System Settings → Privacy & Security.
2. Choose **Sign in…** and enter your Mac password. macOS asks for it; Leakky never sees it.
3. Follow the **Full Disk Access** steps on the page. After every update, switch that access off
   and on again: macOS ties it to the exact build.
4. **Allow** notifications from Leakky when macOS asks. Clicking one then opens that alert. If you
   don't, nothing pops up: alerts are only listed in Leakky, which reminds you about it.

You sign in again after quitting the app, after each restart, and at least every 7 days. Until you
do, the menu bar says "Sign in to see alerts"; the monitoring and the desktop notifications work without it. To remove
everything, use **Leakky → Uninstall Leakky…**; your alerts are kept unless you tick the box.

### Without installing

Try it without installing anything (no root needed):

```sh
cargo run -p leakky -- replay fixtures/sample.ndjson            # every bundled scenario
cargo run -p leakky -- replay fixtures/sample.ndjson --db /tmp/demo.db
cargo run -p leakky -- ui --serve --db /tmp/demo.db             # browse it in the dashboard
```

### Bundled test scenarios

`fixtures/sample.ndjson` contains 9 attack scenarios and several harmless look-alikes. All 9 are
detected and the look-alikes stay quiet, and the test suite checks both on every change.

These scenarios were **written alongside the rules**. They show that the whole pipeline works
end to end; they are **not** evidence of real-world detection coverage.

| Scenario | Leakky reports |
|---|---|
| An AI agent reads `.env` and AWS credentials, then `curl`s them to a paste site | Secret read → upload to a new server (**Act now**) |
| An editor extension's helper reads an SSH key and uploads it | Credited to that extension (**Act now**) |
| An `npm install` script drops a LaunchAgent, edits `.zshrc`, gets a permission | Persistence alerts, then "auto-start item has now run" |
| An agent prints a Keychain password, then goes online | Keychain read → network (**Act now**) |
| An MCP server started by an agent reads browser cookies | Credited to the MCP server (**Check soon**) |
| An agent downloads a binary and runs it from `/tmp` | Download → run (**Check soon**) |
| An editor is started with an injected library | Code injection (**Check soon**) |
| A new MCP server appears in a project config | Inventory change (**Review**) |
| A "coding test" repo from a fake job interview fetches its payload at runtime, reads browser logins, a MetaMask vault, an Exodus wallet and a Telegram session, zips and uploads them, takes a silent screenshot, removes the download flag and installs a hidden second stage | An alert at **every step**, ending in secret read → upload (**Act now**). A composite of behaviours publicly described for fake-interview and macOS info-stealer malware, not a real malware sample. |
| A browser reads its own Keychain item; an agent reads its own login token | Nothing (benign controls) |

## How it works

```
 eslogger (Endpoint Security) ─┐
 lsof + nettop (network)  ─────┤   ┌───────────────────────── root daemon ──────────────────────────┐
 snapshot diffs (persistence) ─┼──▶│ normalize → attribute → rules / sequences / baselines → SQLite │
 inventory (extensions, MCP) ──┘   └────────────────────────────────┬───────────────────────────────┘
                                                                    │ read-only DB + narrow request pipe
                                                  dashboard on 127.0.0.1 (runs as `_leakky`, not root)
```

1. **Observe.** Four sensors cover different things:
   - file, process and permission activity, via Apple's `eslogger` (system-wide);
   - network connections and upload sizes, via `lsof` and `nettop`, plus `tcpdump` for TCP
     connections too short for those (opening and closing packets only, no contents);
   - startup items and permissions, via snapshot diffs;
   - installed extensions and MCP servers.
2. **Filter.** Most raw events are dropped early: Apple's own daemons, and paths no rule
   cares about. On my Mac that's about 97% of them.
3. **Attribute.** A live process tree credits each action to the app, AI agent, extension or
   MCP server behind it, with a confidence level.
4. **Detect.** YAML rules, a correlator for multi-step patterns, and per-program baselines
   produce findings. Findings are grouped into one alert per program and rule.
5. **Store.** Findings and events are redacted, then written to SQLite with retention limits.
6. **Explain.** The dashboard turns each alert into plain language.

The engine is pure Rust with no I/O, so the same input always gives the same findings. That's
what makes `replay` and the tests deterministic. Design details are in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Commands

| Command | What it does |
|---|---|
| `./install.sh` | Build, install root-owned copies, run at every boot (`--uninstall` to remove) |
| `./start.sh` | Run in the foreground until Ctrl-C (your terminal needs Full Disk Access) |
| `sudo leakky ui` | Open the dashboard with a one-time sign-in link |
| `leakky doctor` | Check what this Mac is missing |
| `leakky replay FILE` | Run the engine over recorded events (`--json`, `--db`, `--min-severity`) |
| `leakky ui --serve --db FILE` | Browse a database without the daemon |
| `leakky export FILE` / `--alert ID` | Write a scrubbed trace for a bug report to stdout (`--keep-paths`, `--keep-network`) |
| `sudo leakky decoys add` / `list` / `remove` | Plant fake secrets that alert you when a program opens one |
| `leakky rules check` | Validate rules and run their built-in tests |
| `leakky run` | The daemon itself (`--notify`, `--all-users`, `--no-ui`, `--ui-port`, `--sample-raw`) |

## FAQ

**Why does it need root?**
Apple's system activity feed (`eslogger`, built on Endpoint Security) is only available to
root, and only with Full Disk Access. Seeing the network connections of system processes needs
root too. There's no supported way to get this activity without root on macOS.

**Why should I trust a root tool to watch my other tools?**
You shouldn't trust it blindly, and that's a fair concern. Here's what you can check:
- It's open source and small (about 16k lines of Rust, tests included).
- You build it yourself, and the build uses the exact dependency versions in `Cargo.lock`.
- It makes no network connections of its own, and includes no HTTP client. (Building it
  downloads its Rust dependencies, pinned in `Cargo.lock`.)
- The web dashboard runs as a separate unprivileged account, not as root.

The controls are described [below](#how-leakky-protects-itself). They have **not** been
independently audited. Reviews and attempts to break it are welcome; see [`SECURITY.md`](SECURITY.md).

**The installer says Leakky can't be installed safely. What now?**
Leakky runs as root from `/usr/local/libexec/leakky`. If one of the folders on the way belongs to
your own account (some old Homebrew setups do this), any program you run could swap Leakky for
something else and get root, so it won't install there. Give the folder named in the message back to
the system, then install again. For `/usr/local`:

```sh
sudo chown root:wheel /usr/local && sudo chmod go-w /usr/local
```

If only `/usr/local/bin` belongs to your account, Leakky installs, but without the short `leakky`
command. Use `sudo /usr/local/libexec/leakky/leakky` in its place.

If the message names a link, check where it leads before you change anything.

**Does it watch every app on my Mac?**
The sensors see activity system-wide. By default Leakky keeps what's done by the user at the
screen and by system processes (`--all-users` adds other people's). The rules focus on what matters for
developers: credentials, uploads, persistence and tampering. Some rules are deliberately scoped
to developer tools; for example, browsers reading their own saved passwords aren't flagged. So
it gives broad visibility, with alerts tuned to the developer-tool threat. It doesn't detect
everything an arbitrary app might do.

**How was detection tested?**
- 104 rule-level tests: each rule shows what it catches, plus one "no match" test per exception.
- The 9 bundled scenarios and their harmless look-alikes.
- Short recordings of real `eslogger` output from macOS 26.5, which parse with no unknown records.
- Running it on my own Mac, where false alarms (browsers, IDEs, VPN software, its own processes)
  were found and fixed. The wallet, password-manager and chat rules have mainly been tested
  against the bundled scenarios.

There is no independent or real-malware evaluation yet.

**What does it cost my Mac?**
On my 8 GB MacBook (Apple silicon), in two samples of under a minute while the Mac was busy:
- about 45 MB of memory in total across Leakky, its dashboard, the Mac app and the helpers
  (`eslogger`, `nettop`, `tcpdump`);
- about 15% and 26% of one CPU core, most of it Apple's `eslogger`. It follows how much the Mac
  is doing: an earlier 6-minute sample of light use came to about 3%.

Leakky checks everything but **only stores what it flagged**: activity that raised nothing is
never written to disk. The more serious a finding, the longer it's kept: learning notes for
30 days, FYI and Review for 90 days, Check soon and Act now (with their evidence) for a year.

The database is also capped at **60 MB** (database plus its write-ahead log). It's checked every
minute: above 45 MB the least serious records are removed first, oldest first, and the space is
given back to the disk straight away. Act-now evidence is the last thing to go, and alerts, mutes,
history and learned baselines are never removed for space. If the disk itself gets low, only
evidence for Review level and up is stored until space is free.
Heavy activity (large builds, `npm install`) uses more.

For the detection engine alone, replaying a file with no sensors, a synthetic 1-million-event
benchmark ran at ~440,000 events/s with 15 MB peak memory. That's a measure of engine headroom,
not of the whole monitor.

**Is the first week noisy?**
A little. For its first 7 days Leakky learns what each program normally does; those notes are
kept out of the main alert list. Expect a few real alerts that turn out to be expected
behaviour: dismiss them, or mark them "normal for this app".

**What are decoys?**
Fake secrets you plant yourself. Nothing on your Mac needs them, so a program that opens one is
looking through your files, and you get an "Act now" alert. They're off until you add one, in the
app's **Decoys** tab (it asks for your password) or in Terminal:

```sh
sudo leakky decoys add                # a fake SSH key (or: passwords, bank-details, wallet-backup, …)
sudo leakky decoys add passwords --folder "Documents/My taxes"
sudo leakky decoys list
sudo leakky decoys remove 1           # or --all; a file that changed since is left alone
```

Leakky makes up an ordinary-looking name (`--choose-name` asks you for one) and random contents that
work nowhere. The file can go anywhere in your home folder except `~/Library`, git projects (it could
get published) and folders copied to the cloud (Leakky can't watch your other devices). It never
replaces anything. macOS records when each file last changed, which no program can fake, so a careful
thief could notice that an old-looking decoy was planted recently. The list of decoys is readable only with your password, and notifications and
`sudo leakky export` leave the names out. A program running as you can still see the files, just not
which are fake. Backup, search or antivirus programs may set one off: mark those "normal". Leakky
doesn't count Apple's own services and apps (Spotlight, Finder, TextEdit), and can't see a file being
duplicated without being opened.

**How do I report a bug without sharing my data?**
`leakky export` writes a scrubbed trace that `leakky replay` runs, so a maintainer can see the
same alerts without seeing your Mac:

```sh
sudo leakky export --alert 12 > trace.ndjson             # the evidence behind dashboard alert 12
sudo leakky run --sample-raw                              # or record 30 s of activity, then:
sudo leakky export "/Library/Application Support/Leakky/eslogger-sample.ndjson" > trace.ndjson
```

It replaces tokens, your user and Mac names, email addresses, website names and IP addresses
(consistently, so the same server stays the same server), and the names of your own files and
folders. It keeps what detection needs: dot-folders like `~/.ssh`, `~/Library`, the standard
folders, extensions and `node_modules` packages. Paths inside commands are treated the same way,
but web address paths (`https://…/this-part`) are kept. Times are shifted to start at 2025-01-01. It
runs locally, writes only to stdout, and finally checks that no known user, Mac or website name
is left. **Read the file before you share it**: it can't know every private word (a project
name inside a command, for example). An alert's evidence holds only the steps Leakky stored,
so a multi-step alert may need a recording to reproduce fully.

## How Leakky protects itself

Leakky runs as root and holds a map of where your secrets live, so a bug in Leakky matters as
much as what it detects. These are the controls it has (described, not audited):

- 🔒 **Root runs only root-owned code and rules.** It refuses to start if the program, rules
  or data folder can be changed by anyone else (a developer-only flag overrides this), and it
  writes files without following symlinks.
- 🧱 **The web server isn't root.** The dashboard is a separate process running as a hidden,
  password-less account. In Leakky's data folder it can read the database and nothing else, and it changes alerts only
  by asking the daemon, which re-checks every request.
- 🔑 **A new sign-in takes your password.** The one-time link comes over a root-only local socket.
  Leakky checks that the program on the dashboard port really is its own dashboard. Sessions
  aren't cookies and last 7 days; muting needs a sign-in from the last 15 minutes. The Mac app keeps
  yours in memory only. If you use `sudo leakky ui`, your browser saves it in a file: a program
  running as you could copy it to read and dismiss alerts, but not to mute them after those 15 minutes.
- 🧾 **Changes leave a trace.** A log that Leakky never edits or deletes (enforced in the database,
  though root could still alter it) records every dismiss and mute. Mutes expire,
  gaps in monitoring are reported at the next start, and changes to Leakky's own files raise an alert.
- 🫥 **Harder to blind.** Each sensor sends health heartbeats, and large numbers of dropped events are detected.
  Memory and disk use are bounded, and it handles hostile input such as FIFOs, huge files,
  iCloud placeholders and odd process names.
- 🤐 **Private by default.** The database is root-only, and common forms of passwords and tokens in
  command lines are redacted before storage. It records *which* files programs open, never what's in them; the only
  files it reads itself are its inputs (extension manifests, MCP configs, launch items, permission
  settings, and a decoy before it deletes it). To name network destinations it reads two things locally: DNS answers and the
  website name at the start of secure connections. Those names stay in memory; a name is saved
  only as part of a flagged connection. New destinations are remembered by address block, never
  by name, and web browsers get no "new site" notes, so the database never becomes a browsing history. Only the user at the screen is watched
  unless you pass `--all-users`.

## What it can't do

- **It doesn't block anything.** It only tells you, after the fact.
- **It's not an audited security product.** It's an early v0.1, and the controls above haven't
  been independently reviewed.
- **Root beats it.** Anything that already has root can stop it. Leakky then reports the gap
  the next time it starts.
- **It has blind spots, and the rules are public.**
  - To stay quiet, it skips Apple's own daemons and system paths, and some rules ignore trusted programs.
  - An attacker who reads the rules can try to work around them, for example by acting through
    built-in tools like `python3` or `osascript`.
- **It doesn't see inside traffic.** It sees where data went and how much, not what was sent.
  A destination is shown as an address when no name was seen for it (e.g. some encrypted DNS
  setups, or apps that hide the name in the secure-connection setup). Very short
  exchanges (under about 2 seconds) over QUIC (HTTP/3) or other UDP can be missed.
- **Its view depends on `eslogger`.** A macOS update could change it. Leakky shows a "partly
  blind" warning when it can't read the feed, rather than a false all-clear.
- **The download isn't signed yet**, so macOS can't confirm who made it. It's for Apple silicon only, and Full Disk
  Access must be re-granted after each update.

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
| A sensor in another language | Send the same `Event` JSON lines | See `sensors-swift/` |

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
| Dashboard: plain-language alerts, dismiss/mute, audit log, unprivileged web server | ✅ Done |
| Self-protection: trusted paths, health checks, tamper evidence, resource limits | ✅ Done |
| Desktop notifications for serious new alerts | ✅ Done |
| Website names for network destinations | ✅ Done |
| Evaluation against real-world samples, not just bundled scenarios | Planned |
| Signed and notarized releases (Full Disk Access survives updates) | Planned |
| v2: Swift Endpoint Security and Network Extension sensors in a signed app | Planned |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                        # 133 tests (plus 104 rule tests), no root needed
cargo run -p leakky -- rules check         # rules and their inline tests
node crates/leakky/tests/ui/check.mjs      # dashboard, in headless Chrome (Node 22+; build first)
```

The tests include fuzz-style tests for the eslogger, `lsof` and `nettop` parsers, a property
test that token-shaped secrets don't survive redaction, an end-to-end test of the unprivileged
dashboard, and a check that no real machine data is in the repo. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Credits

The dashboard's design was inspired by [lookout](https://github.com/TheRohit/lookout), a network
dashboard for OpenWrt routers by Rohit Meshram. No code was copied from it.

## License

Leakky is licensed under the [MIT License](LICENSE).
