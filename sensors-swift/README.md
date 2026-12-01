# sensors-swift (v2, not built yet)

The v2 sensors replace the v1 `eslogger` subprocess and `nettop`/`lsof` polling
once Leakky ships as a signed app (docs/ARCHITECTURE.md §10, milestone M6).
Nothing in this directory is built today.

| Target | Framework | Replaces |
|---|---|---|
| `LeakkyES.systemextension` | EndpointSecurity.framework (`es_new_client`, inverted `es_mute_path` so only sensitive paths reach us) | `eslogger` subprocess |
| `LeakkyNE.systemextension` | NetworkExtension `NEFilterDataProvider`, monitor mode (every verdict is `.allow`) | `nettop` + `lsof` polling |
| `Leakky.app` | SwiftUI menu-bar app: installs the extensions, shows notifications | `osascript` notifications |

## The rule: sensors stay thin

The Swift code **only** observes and serializes. It holds no rules, baselines,
attribution or scoring. Everything after "an event happened" stays in the
Rust daemon, so v1 and v2 detect identically and the same `fixtures/*.ndjson`
test both.

## Wire protocol

- Transport: unix domain stream socket `/var/run/leakky.sock`, created by
  the Rust daemon (root:wheel, 0600). The sensors connect as clients and
  reconnect with backoff.
- Framing: NDJSON. One `lk_schema::Event` per line, UTF-8.
- Schema: exactly `crates/lk-schema/src/lib.rs`. Set `v` to `SCHEMA_VERSION`.
  New fields are additive and `#[serde(default)]`, so older sensors keep working.
- `source`: `es_native` for the ES extension, `ne` for the network extension.
- `process.pidversion` and `responsible_pid` come from the audit tokens and
  should always be filled; v2 can fill them reliably where v1 can't.
- The NE sensor emits `net_connection` with `remote_host` set from
  `remoteHostname`/SNI (closing the v1 hostname gap), plus `net_bytes` per flow.
- Health: report drops, restarts and degraded modes as `sensor_health` events.

Example line:

```json
{"v":1,"ts":1795900009300,"source":"ne","process":{"pid":730,"pidversion":4,"exe":"/usr/bin/curl"},"kind":{"type":"net_connection","proto":"tcp","remote":"203.0.113.50:443","remote_host":"paste.example.net","state":"established"}}
```

Still to decide in M6: a hello/version handshake on connect, backpressure
(drop vs block when the daemon is slow), and whether the socket peer is
authenticated by audit token.

## Requirements (why this is v2)

- Apple Developer Program membership
- Endpoint Security client entitlement (`com.apple.developer.endpoint-security.client`), requested from Apple
- Network Extension entitlement (content filter provider)
- Notarization, plus user approval of the system extensions on first install
