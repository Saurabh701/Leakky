# Security policy

Leakky runs as root and records where your secrets live, so security bugs in
Leakky itself are taken seriously.

## Reporting a vulnerability

**Please don't open a public issue.** Report privately through GitHub:
**Security → Report a vulnerability** on this repository
(https://github.com/Saurabh701/Leakky/security/advisories/new).

Include:

- what an attacker can do, and what access they need to start with (for example
  "any program running as the logged-in user");
- steps to reproduce, using fake data;
- the Leakky commit and macOS version.

**Never include real logs, databases, `eslogger-sample.ndjson` or `ui.token`.**
They contain your file paths, commands and secrets locations.

## What to expect

Leakky is maintained by one person in their spare time. I aim to:

- acknowledge a report within 7 days;
- agree on a fix and a disclosure date with you, normally within 90 days;
- credit you in the advisory, unless you'd rather not be named.

Only the latest commit on `main` is supported. There are no backports.

## In scope

- Anything that lets a non-root program gain root, run code as the
  `_leakky` account, read Leakky's data or dashboard key, sign in to the
  dashboard, or change alerts without the user's knowledge.
- Ways to blind Leakky (stop a sensor, drop events, crash or hang the daemon)
  without root and without a visible "partly blind" warning or monitoring-gap
  alert.
- Secrets reaching the database or logs despite redaction.
- Dashboard issues: XSS, CSRF, DNS rebinding, session theft.

## Out of scope

- Attacks that already need root. Leakky can't stop root; it only aims to
  leave evidence (see `docs/ARCHITECTURE.md` §9).
- A specific malicious behaviour that the rules don't detect. That's a
  detection gap: please open a normal issue or a pull request with a rule and
  tests. Use a private report only if the gap is a general bypass of a whole
  sensor.
- Denial of service that needs local admin rights.

## Safe harbour

Good-faith research on your own machine, following this policy, is welcome. I
won't pursue legal action over it.
