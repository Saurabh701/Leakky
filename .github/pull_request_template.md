## What changes for users

## Security impact
<!-- Daemon, dashboard, install.sh, rules exceptions: what could an attacker do differently? "None" is a fine answer if true. -->

## Checklist
- [ ] `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked` pass
- [ ] `leakky rules check` passes (rule changes come with `match` and `no_match` tests)
- [ ] No real paths, usernames, tokens or logs in code, fixtures or this description
