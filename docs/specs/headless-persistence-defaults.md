# Spec: Headless CLI persistence defaults for `logbook` and `traffic-ledger`

Status: Implemented
Owner: pm
Tracks: issue #1218
Related: [ADR-0014](../adr/0014-logbook.md), [ADR-0015](../adr/0015-traffic-ledger.md), [api-listener.md](api-listener.md)

## Problem Statement & Motivation

In `full` / release builds, both SQLite persistence stores (`logbook` under `<home>/logbook/logbook.db` and `traffic-ledger` under `<home>/traffic/traffic.db`) previously defaulted to `enable: true` in the standalone `meow` CLI regardless of whether any `external-controller*` endpoint was configured.

In headless server deployments (e.g., server inbound `vless`, `anytls`, `shadowsocks`, or `wireguard` nodes that intentionally omit `external-controller*` so no management port is exposed), no in-process consumer can query `GET /logbook` or `GET /traffic/ledger`. Defaulting both stores to enabled in headless CLI deployments caused three concrete issues:

1. **Unintended multi-user destination logging:** Unlike `logbook`, `traffic-ledger` records traffic destinations (`hosts: true` by default — registrable domains and canonical IP addresses retained for 62 days; ADR-0015). On a headless proxy server serving inbound users, silently writing a persistent 62-day destination ledger to disk when no controller is configured violates operator privacy expectations.
2. **Spurious read-only filesystem warnings under hardened `systemd` units:** Server deployments running under `ProtectSystem=strict` and `ProtectHome=true` (without `-d` pointing at a writable state directory) emitted two `WARN` lines on every boot (`traffic ledger: cannot open ./meow/traffic: Read-only file system (os error 30); not recording` and `logbook: cannot open ./meow/logbook: Read-only file system (os error 30); not recording`) for subsystems the deployment cannot query.
3. **Avoidable background overhead:** Opening both SQLite WAL stores spawns dedicated writer threads (plus the `meow-app-lookup` socket-owner lookup thread on local flows when `apps: true`) and allocates per-flow `LedgerTag` accounting on a daemon that already sets `tunnel.statistics().set_headless()`.

## Scope

### In scope (`crates/meow-app/src/main.rs`)

- Gate the omitted (`enable: None`) default of `logbook` and `traffic-ledger` independently in the standalone `meow` CLI daemon on whether at least one servable `external-controller*` endpoint is configured at startup (taking CLI `--ext-ctl*` overrides, platform gates, and the `api-tls` build feature into account).
- Preserve explicit `enable: true` and `enable: false` overrides in both headless and controller-enabled modes.
- Keep `logbook::apply` and `traffic_ledger::apply` ahead of `meow_config::build_config` so startup `proxy-provider` load failures and cross-restart recovery events continue to record when `logbook` is enabled.
- Update configuration examples, ADRs, API/migration/OpenWrt docs, and `CHANGELOG.md`.

### Out of scope (preserved unchanged)

- **Library and mobile FFI embedders (`meow-config`, `meow-android`, `meow-ios`):** Mobile and desktop embedders read `logbook.db` and `traffic.db` directly across process boundaries via `meow_common::logbook::read` and `meow_common::traffic_ledger::read` without running an HTTP `external-controller` (ADR-0014, ADR-0015). `RawLogbook::enabled`, `RawTrafficLedger::enabled`, and `GeneralConfig::logbook` in `meow-config` remain `None => true`.
- **`meow -t` offline validation:** `meow -t` exits before calling `logbook::apply` or `traffic_ledger::apply` and never touches either store.

## Effective Enablement Matrix (Standalone CLI)

Each subsystem resolves independently via:

```text
effective_enable(explicit: Option<bool>, controller_servable: bool) -> bool
  = explicit.unwrap_or(controller_servable)
```

| `controller_servable` | `logbook.enable` / `traffic-ledger.enable` | Effective state | On-disk / runtime effect |
| --- | --- | --- | --- |
| `false` (headless) | omitted (`None`) | **`false`** | Neither directory nor SQLite DB is opened or created; zero `WARN` lines on read-only filesystems; no writer/lookup threads spawned |
| `false` (headless) | `Some(true)` | **`true`** | Store opens and records under `<home>/logbook/` or `<home>/traffic/` (e.g. for offline `sqlite3` inspection) |
| `false` (headless) | `Some(false)` | **`false`** | Disabled |
| `true` (controller servable) | omitted (`None`) | **`true`** | Store opens and records as before; `GET /logbook` and `GET /traffic/ledger` report `enabled: true` (in `full` builds) |
| `true` (controller servable) | `Some(true)` | **`true`** | Enabled |
| `true` (controller servable) | `Some(false)` | **`false`** | Disabled; API endpoints report `enabled: false` |

Mixed configurations resolve independently (e.g., a headless node with `logbook: { enable: true }` and omitted `traffic-ledger` enables `logbook` while keeping `traffic-ledger` disabled).

## Pre-Build Controller Servability Resolution

### Startup Ordering Constraint

`meow_config::build_config` performs initial `proxy-provider` loads (`ProxyProvider::initial_load`), which emit `proxy-provider.update` failure events and query `logbook::failing` to record cross-restart recoveries. Therefore `meow_common::logbook::apply` must continue to run **before** `meow_config::build_config`.

### Predicate Definition (`raw_controller_servable`)

Before `logbook::apply` and `traffic_ledger::apply`, `run_application_inner`:

1. Validates `--ext-ctl` (`Option<&str>`) into `cli_ext_ctl: Option<SocketAddr>` using the existing `SocketAddr` parser, failing fast on malformed `--ext-ctl` flags before opening SQLite databases or starting `build_config` network I/O.
2. Evaluates `raw_controller_servable(&raw, cli_ext_ctl.is_some(), &args)` across all four controller transports, honoring empty-override preservation (`--ext-ctl-{tls,unix,pipe} ""` does not clear a non-empty YAML key, matching `apply_ext_controller_overrides` and [api-listener.md](api-listener.md)):
   - **Plain TCP:** `cli_ext_ctl.is_some()` or `raw.external_controller` is non-empty (`Some(s)` with `!s.is_empty()`).
   - **HTTPS (`api-tls`):** `cfg!(feature = "api-tls")` and either `--ext-ctl-tls` or `raw.external_controller_tls` is non-empty. (A TLS-only config on a `minimal` build without `api-tls` is headless.)
   - **Unix socket:** `cfg!(unix)` and either `--ext-ctl-unix` or `raw.external_controller_unix` is non-empty. (A Unix-only config on Windows is headless.)
   - **Named pipe:** `cfg!(windows)` and either `--ext-ctl-pipe` or `raw.external_controller_pipe` is non-empty. (A pipe-only config on Unix is headless.)

### Post-Build Equivalence Invariant

For every configuration that passes `build_config` (which rejects any non-empty malformed `raw.external_controller` via `parse_optional_socket_addr`), `raw_controller_servable` is identically equal to `api_endpoint_servable(&config.api)` after `cli_ext_ctl` and `apply_ext_controller_overrides` are applied. A `debug_assert_eq!(controller_servable, api_endpoint_servable(&config.api))` pins this invariant so future transport additions cannot drift.

If `raw.external_controller` in YAML is non-empty but malformed (e.g. a port typo on a controller-enabled deployment), `raw_controller_servable` evaluates `true` so an existing `logbook.db` still records the failed startup (`engine.stop` with `Stop::Failed`) when `build_config` rejects the address.

## Reload and Background Refresh Semantics

- **Headless daemon (`controller_servable == false`):** `ApiServer` is not spawned, so `PUT /configs` cannot run. Periodic background rebuilds (`subscription_refresh`, `geodata_fetch`) never call `logbook::reconfigure` or `traffic_ledger::reconfigure`, so the startup persistence posture holds for the process's lifetime.
- **Controller-enabled daemon (`controller_servable == true`):** `external-controller*` is a startup snapshot (`PUT /configs` never unbinds running controller listeners until restart). Any daemon executing `PUT /configs` still has an active controller serving `/logbook` and `/traffic/ledger` (including daemons whose controller came solely from `--ext-ctl*` while YAML omitted `external-controller*`), so `swap_config_and_reconcile_tun` resolving `None => true` via `RawLogbook::enabled` / `RawTrafficLedger::enabled` remains exact.

## Verification Plan

1. **Unit tests (`crates/meow-app/src/main_tests.rs`):**
   - Full 6-cell `(controller_servable, explicit_enable)` matrix on `effective_cli_persistence`.
   - `raw_controller_servable` parity with `api_endpoint_servable` across omitted/empty YAML keys, YAML `external-controller*`, CLI `--ext-ctl*` overrides, empty CLI overrides (`--ext-ctl-tls ""`) preserving YAML endpoints, `api-tls` feature gating, and platform (`unix` vs `windows`) gating.
   - `parse_cli_ext_ctl` accepting valid IPv4/IPv6 socket addresses and rejecting empty/malformed values.
2. **Process-level integration tests (`crates/meow-app/tests/offline_config_test.rs`):**
   - Headless daemon on a read-only (`0o555`) home directory with omitted `logbook` / `traffic-ledger` starts cleanly, serves traffic/listeners, creates neither `logbook/` nor `traffic/`, and emits zero `logbook` / `traffic_ledger` `WARN` lines on stdout/stderr.
   - Headless daemon on a writable `-d` directory with omitted `logbook` / `traffic-ledger` creates neither `logbook/logbook.db` nor `traffic/traffic.db`; explicit `enable: true` on a headless daemon creates the opted-in store(s).
   - Daemon started with `--ext-ctl 127.0.0.1:<port>` (YAML omitting `external-controller*`, `logbook`, and `traffic-ledger`) opens both stores by default (`GET /logbook` and `GET /traffic/ledger` report `"enabled": true`), whereas explicit `enable: false` with a configured controller leaves both stores uncreated and reporting `"enabled": false`.
