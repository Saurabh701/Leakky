# Contributing to Leakky

Thanks for helping. Bug reports, false-positive reports, new rules and fixes
are all welcome. For security issues, see [SECURITY.md](SECURITY.md) instead.

## Before you open an issue

- **Never paste raw logs, the database, `eslogger-sample.ndjson` or `ui.token`.**
  They contain your file paths, commands and where your secrets live. Describe
  what happened, or reduce it to a small example with fake paths (`/Users/dev/…`).
- Include your macOS version, chip (Apple silicon or Intel) and the Leakky commit.
- Run `leakky doctor` and include its output (it contains no personal data).
- To show what happened, attach a scrubbed trace: `sudo leakky export --alert ID > trace.ndjson`
  (or export a `--sample-raw` recording). Read it before attaching; `leakky replay` runs it.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run -p leakky -- rules check
node crates/leakky/tests/ui/check.mjs   # after changing crates/leakky/ui (needs Chrome and Node 22+)
```

On Linux, building also needs `clang` (for the part that runs in the kernel).
`sudo linux/test-sensor.sh target/debug/leakky` runs the real monitor for a
few seconds and checks what it notices. Use a virtual machine or CI for that:
it adds a user and removes it again.

Everything except the live daemon runs without root. `replay` runs the full
engine over a recorded file, which is the best way to test detection changes.

## Rules (`rules/*.yaml`)

Rule changes are security-sensitive. An exception added "to fix a false
positive" can quietly switch a detection off. So:

- every rule needs at least one `expect: match` test;
- a rule with N `unless` exceptions needs at least N `expect: no_match` tests,
  one showing what each exception lets through;
- explain in the pull request why an exception is safe, meaning why an attacker
  can't simply use that path or program;
- fill in `why`, `advice` and `often_harmless` in plain language for
  non-technical readers.

`rules check` enforces the test requirements, and CI runs it.

## Code

- No `unsafe` (the crates forbid it). The only exceptions are two small
  privilege functions in `lk-sensors` (`euid`, `drop_privileges`).
- No network client crates. Leakky must never send data anywhere.
- Anything that reads input other programs can influence (paths, command lines,
  process names, config files) must survive hostile input: add a case to the
  `hostile_input` tests.
- Anything the root daemon writes must go through `lk_sensors::secure` (no
  following symlinks, never `chown`).
- Fixtures must contain only fake data. A test checks for real usernames,
  hostnames and tokens.

## Pull requests

Keep them focused, with tests. Describe the user-visible change and, for
anything touching the daemon, the dashboard or `install.sh`, what it means for
security.
