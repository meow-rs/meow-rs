# Changelog

All notable changes to meow-rs are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Release notes are mirrored onto the GitHub Release for each tag; this file is
the canonical, in-repo source a release is cut from.

## [Unreleased]

### Added

- **Android package-name resolution in Linux process lookup** — In `target_os = "linux"` builds (such as `aarch64-unknown-linux-musl` binaries running under Root/KSU on Android; native `target_os = "android"` continues to use `enable_inbound_process_info()`), when `/proc/<pid>/exe` resolves to Android's zygote binary (`/system/bin/app_process*`), process lookup performs a bounded (512-byte) read of `/proc/<pid>/cmdline`, truncates `argv[0]` at NUL/whitespace/control characters, and deliberately strips `:process` suffixes (such as `:push` or `:remote`) so `PROCESS-NAME` rules and `/connections` identify the actual Android app package name.

## [0.34.2] - 2026-12-31

### Added

- **9-language UI localization** (#1232) — Added English, Simplified Chinese (`zh-CN`), Traditional Chinese (`zh-TW`), Russian (`ru`), Persian (`fa`, RTL), Arabic (`ar`, RTL), Vietnamese (`vi`), Turkish (`tr`), and Burmese (`my`) translations for both the built-in `/ui` console (`ui-i18n` feature, included in `full` and excluded from `minimal`) and OpenWrt `luci-app-meow` (compiled `.lmo` catalogs bundled directly in `.ipk` and `.apk`, with LuCI `#lang=` handoff to `/ui`).
- **Mihomo Unix controller compatibility** — `--mihomo-compat` accepts the launcher's `-ext-ctl-unix` flag, checks the socket owner's UID for local controller access and returns a list from `GET /group` on that socket. Other listeners keep their existing behaviour.
- **macOS TUN route exclusions** — Global auto-routing now honors `route-exclude-address` for IPv4 and IPv6 by splitting the TUN routes around the excluded networks. This also applies to named TUN listeners.
- **VLESS XHTTP over HTTP/3** (#1151). Set `tls: true` and `alpn: [h3]` to use QUIC with `stream-one`, `stream-up` or `packet-up`. The `xhttp-h3` feature ships in `full`. Required ECH must be accepted before any HTTP request is sent.
- **XHTTP `stream-up` and `packet-up` modes (#1151):** `network: xhttp` now supports Xray/mihomo `splithttp` split modes alongside `stream-one`. `packet-up` opens a long-lived `GET <base>/{session}` downlink and uploads sequence-numbered `POST <base>/{session}/{seq}` chunks from a bounded pipe (capacity drawn from `sc-max-each-post-bytes`, default 1,000,000) paced by `sc-min-posts-interval-ms` (default 30; first POST immediate, subsequent POSTs spaced by the interval, tail flushed promptly on shutdown/drop), with bounded response pipelining and `content-length`; `stream-up` uses a streaming `POST <base>/{session}` paired with the same GET downlink. Requests share the existing multiplexed h2 connection (`connect_shared`/`reuse`), reuse Xray's session-in-path/seq-in-path defaults, padding `Referer` (overriding a user-supplied `Referer`, as Xray does), and `Content-Type: application/grpc` placement (streaming POSTs only, overriding a user `Content-Type` unless `no-grpc-header`). `xhttp-opts.mode: auto` (and an empty/absent mode, matching Xray's `NormalizedMode`) resolves to `stream-one` under REALITY and `packet-up` otherwise. Both kebab-case (`sc-max-each-post-bytes`) and Xray camelCase (`scMaxEachPostBytes`, `xPaddingBytes`, `noGRPCHeader`, `{from,to}` range objects) keys are accepted in YAML `xhttp-opts` and `vless://` share-link `extra` JSON objects (with top-level share-link `path`, `host`, and `mode` query parameters taking precedence over `extra`), with range parsing matching mihomo/Xray (scalar, `min-max`, array or `{from,to}`; `sc-min-posts-interval-ms` max 0 is rejected like mihomo, while a range whose min is 0 disables pacing via Xray's `From > 0` gate). Conflicting kebab-case/camelCase alias spellings are rejected; the HTTP/2 path narrows mixed `[h2, http/1.1]` to `["h2"]` with a warning. `x-padding-bytes` accepts scalar/string/array/`{from,to}` ranges; following Xray's normalization (mihomo leaves `0`/`0-0` literal), any range ending at 0 (`0`, `"0-0"`, `[0,0]`, `{from:0,to:0}`) becomes the default `100-1000`, while empty/whitespace range strings fall back to defaults like mihomo. Recognized wire-affecting options that are not implemented fail closed across both YAML `xhttp-opts` and share-link `extra` with an explicit error instead of being silently ignored (Class A per ADR-0002): `download-settings`, non-path session/seq placement, non-body uplink-data placement, non-POST `uplink-http-method`, `x-padding-obfs-mode`, remaining padding method/key/header/placement overrides, non-empty session/seq/uplink-data keys (including Xray's `sessionIDKey`), `h2-params`/`h2Params`, non-zero `uplink-chunk-size`, YAML/nested `extra`, and non-default session-id tables/lengths.
- **Support `dns.fake-ip-filter-mode: rule` (#1284):** Added Mihomo-compatible ordered rule evaluation for `dns.fake-ip-filter` when `fake-ip-filter-mode: rule` is configured (case-insensitive across `blacklist`, `whitelist`, and `rule`; unknown modes now fail config load instead of silently falling back to `blacklist`). Rules evaluate top-to-bottom with `fake-ip` and `real-ip` actions across `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX` (comma-protected), `DOMAIN-WILDCARD`, `GEOSITE` (with `@attr` support), `RULE-SET` (live `domain` / `classical` providers), and `MATCH`, covering both A and AAAA fake-IP synthesis as well as provider/geosite dependency discovery and `PUT /configs` reloads.
- **Opt-in mihomo DNS proxy tags** — Pass `--mihomo-dns-proxy-tags` to interpret encrypted resolver fragments such as `#edge` as proxy or group names on an exact match. Default SNI handling and bootstrap pools are unchanged.

### Fixed

- **WebSocket TLS negotiation** — VLESS, VMess and Trojan WebSocket clients now offer only `http/1.1` so a server cannot select HTTP/2 before the HTTP/1.1 Upgrade request.
- **Fix Vision DIRECT over VLESS Encryption.** A TLS 1.3 connection could fail after the first response bytes when the peer sent DIRECT. In `native` and `xorpub` modes, the client now switches each direction independently and keeps the underlying transport, including XHTTP over TLS.
- Skip unnecessary DNS and process lookups when an earlier condition already determines the result of a compiled logic rule. For example, a TCP connection can now pass a UDP-only `AND` rule without waiting for its `GEOIP` lookup.
- **Prevent HTTP/mixed listener recursive self-dialing (#1282):** Align plain-HTTP target validation with upstream mihomo (`listener/http/proxy.go` + `upgrade.go`) and RFC 9112 §3.2.2 by refusing non-`Upgrade` origin-form and schemeless requests (such as direct `GET /` watchdog probes sent to the proxy port) with `400 Bad Request` before routing, while keeping origin-form `Host:` routing for validated HTTP `Upgrade` handshakes. In addition, inbound TCP listeners now register their bound endpoints with the tunnel's `DirectPolicyCell` via RAII guards so `DIRECT` dials refuse targets resolving to any active listener of the same tunnel (including DNS/`hosts:` hostnames, IPv6/wildcard binds, `Upgrade` self-dials, cross-listener loops, and `CONNECT`/SOCKS5), preventing 256-connection saturation without affecting remote-proxied targets or other local services sharing the port on a different address.
- **Preserve YAML declaration order in auto-created `GLOBAL.all` (#1277):** Automatically generated `GLOBAL` selectors previously sorted member names alphabetically and relocated the `MATCH` target to index 0, causing Clash dashboards (MetaCubeXD, Yacd-meta) that order proxy groups by `GLOBAL.all` to display groups out of YAML order. `GLOBAL.all` now preserves YAML declaration order (`DIRECT`, `REJECT`, `proxies:` in declaration order, `proxy-groups:` in declaration order, matching mihomo's `proxyList`), while keeping the `MATCH` target (or first dialable outbound) as the default selection via `SelectorGroup::with_default_selected`. Persisted choices, exclusions, and explicitly configured `GLOBAL` groups are unchanged.
- **Keep the configured name of a `type: direct` proxy:** A user-declared direct proxy reported itself as `DIRECT`, so two direct proxies that differ by `interface-name` showed up as `DIRECT`, `DIRECT` in a `select` group and in `GET /proxies`, and selecting one by its configured name failed with `proxy not exist`. They now keep their configured names, as in mihomo. The built-in `DIRECT` and `COMPATIBLE` adapters are unchanged.
- **ECH bootstrap for static proxies** — Startup and full reload now use eligible IP-literal DoH servers from `dns.proxy-server-nameserver` for ECH HTTPS records. A failed lookup in that pool no longer retries through unrelated resolvers.

## [0.34.1] - 2026-12-29

This release ships the complete prebuilt GitHub Release binaries and OpenWrt `.ipk`/`.apk` packages covering all `0.34.0` features (native Tailscale/Headscale, TUIC v5, Surge modules/scripts/MITM/HTTP Capture, Linux TPROXY, and WireGuard/Tailscale throughput improvements), whose `v0.34.0` GitHub Release artifact assembly was skipped due to the 32-bit ARM build error fixed below.

### Fixed

- **Fix 32-bit Linux/Android compilation in `meow-wgstack` `HighResTimer`:** Replaced `libc::c_long::from(dur.subsec_nanos())` (which failed with `i32: From<u32>` on 32-bit targets such as `armv7-unknown-linux-gnueabihf`, `armv7-unknown-linux-musleabihf`, and 32-bit Android) and deprecated `libc::time_t` on musl `time64` with portable `try_into()` / `i32` narrowing conversions for `libc::timespec`.

## [0.34.0] - 2026-12-29

### Breaking Changes

- **`tproxy-port` is a real TCP TPROXY inbound on Linux:** The top-level shorthand now creates a `type: tproxy` listener with `firewall: false` and `transparent: true`, bound per `bind-address`/`allow-lan` (TCP-only, rules owned by the deployer, matching mihomo). Existing Linux configs that relied on `tproxy-port` installing meow's managed output-chain REDIRECT will now start without installing nftables rules; migrate by declaring an explicit managed listener:

  ```yaml
  listeners:
    - name: tproxy
      type: tproxy
      listen: 127.0.0.1
      port: 7893
      firewall: true
      transparent: false
  ```

  On macOS (and other non-Linux platforms) the shorthand keeps its historical managed pf REDIRECT bound to `127.0.0.1`. UDP TPROXY still requires an explicit listener with `udp: true`. Startup logs one notice when the Linux shorthand is used, and scripts/tests/docs are migrated to the explicit managed listener where they rely on managed rules.

### Added

- **Native Tailscale and Headscale support (`type: tailscale`, #1275):** Pure-Rust Tailscale and Headscale outbound proxy and inbound server listener (`tailscale` Cargo feature in the `full` bundle, no Go or `tailscaled` dependency). Implements the TS2021 `Noise_IK_25519` control client (compatible with official Tailscale and Headscale v0.25–v0.29+, OAuth client credentials, interactive `AuthURL` login, `KeyExpiry` enforcement, and streaming `zstd` netmap deltas), DERP v2 relay fallback, STUN + DISCO direct-path hole-punching with fast TSMP blackhole failover, compiled `PacketFilter` / `PacketFilters` inbound ACLs, runtime exit-node switching, subnet routing, and MagicDNS / Split-DNS resolution.
- `meow-cli mitm` can generate a signing CA directly in the profile as `ca-p12` and `ca-passphrase` strings, export its public certificate and install it on macOS, Windows and Linux.
- HTTP scripts can detect the Surge API through `$environment["surge-version"]` and read the Meow kernel version from `$environment["meow-version"]`.
- **HTTP Capture** — Record bounded HTTP proxy and MITM HTTPS exchanges through the dashboard, `meow-cli capture` or the authenticated REST API. Inspect script changes, export NDJSON and explicitly save stopped sessions. [Usage and limits](docs/specs/surge-modules.md#http-capture)
- **Script HTTP client** — Add PUT, DELETE, PATCH, HEAD and OPTIONS, named policies and connection reuse. Redirects and session cookies default to enabled. Set `auto-redirect` and `auto-cookie` to false to opt out.
- **Asynchronous script sessions** — Run concurrent HTTP requests and one-shot timers with a shared deadline and bounded transfer budget.
- **HTTP hook diagnostics** — Inspect active scripts and recent MITM events with `meow-cli script list` and `script logs`. Run a local JSON fixture with `script test`.
- **Modules and scripts** — The full build accepts a single `module` array of HTTP(S) URLs, applies module rules in order and refreshes cached modules every 24 hours. Optional `mitm` enables native TLS termination and HTTP/1.1 header rewrites. QuickJS-NG on Linux and JavaScriptCore on macOS and iOS run module and standalone `script` hooks for matched HTTPS requests and responses. [Configuration and compatibility](docs/specs/surge-modules.md)
- **Top-level `health-check-lazy` configuration option:** Adds an optional top-level boolean `health-check-lazy` (default `true`, exposed on `GET /configs` and hot-reloaded via `PUT /configs`) setting the fallback `lazy` value for checkable `proxy-groups` (`url-test`, `fallback`, `load-balance`) and `proxy-providers` `health-check` blocks that omit `lazy`. Explicit per-group `lazy:` and per-provider `health-check.lazy:` continue to take precedence; setting `health-check-lazy: false` restores eager background probing globally without editing every group or provider.
- **TUIC v5 outbound (`type: tuic`, #1236):** mihomo-compatible TUIC v5 client over quiche + the existing vendored BoringSSL (no second TLS stack), behind the opt-in `tuic` Cargo feature in the `full` bundle (excluded from `minimal`; a feature-off build reports the named build-gap error). Supports `uuid` + `password`, TLS 1.3 exporter auth, TCP streams, UDP in `native` / `quic` / `udp-over-stream` (UoT v2), `reduce-rtt` 0-RTT resumption, heartbeat datagrams, `alpn`, `sni` / `disable-sni` (mihomo parity: also skips certificate verification) / `skip-cert-verify`, `congestion-controller` (`cubic`, `new_reno`, `bbr`, `bbr_meta_v1`, `bbr_meta_v2`), `udp-relay-mode`, `ip` dial-address override, `dialer-proxy` UDP association, and `tuic://` share-link parsing. `heartbeat-interval` is integer milliseconds (default `10000`). TUIC v4 (`token`) nodes fail with an explicit unsupported-version error; `udp-over-stream` requires `udp-over-stream-version: 2`. Unsupported TLS security options (`ech-opts` enabled, `fingerprint`, `name-cert-verify`, `certificate`/`private-key`) hard-error per ADR-0002; tuning keys (`fast-open`, `cwnd`, `max-open-streams`, `max-udp-relay-packet-size`, `bbr-profile`, `request-timeout`, receive-window/MTU knobs) are accepted and warn-ignored for now.

### Changed

- **Tailscale and WireGuard high-throughput data plane (#1288, #1296):** Added multi-peer batched AEAD crypto (`CryptoPool`), UDP GSO/GRO batching, lock-free split `WgStream` halves with zero-copy `WriteBytes`, shared ACK-clocked `TcpTxPacer` and `HighResTimer` sub-millisecond pacing over `2 MiB` direct TX buffers (preventing microburst tail drops on peers with `208 KiB` `rmem_max` or userspace `wireguard-go` queues), and loopback endpoint prioritization when `allow-loopback-endpoints` is enabled.
- HTTP scripts accept `timeout` up to 120 seconds for slow network calls. Active execution across all callbacks stays capped at 30 seconds.
- **Pass script bodies as native JavaScript values.** QuickJS-NG and JavaScriptCore exchange strings and byte views directly for HTTPS hooks and `$httpClient`. Control characters and binary payloads now use the full body allowance.
- **Bound script body buffering across HTTPS connections.** Wire data, replay buffers and decompressed input share 128 MiB on Linux and macOS or 16 MiB on iOS. Under pressure, requests that require buffering fail and responses stream through.
- **Default health-check `lazy` to `true` (upstream mihomo parity):** Checkable `proxy-groups` (`url-test`, `fallback`, `load-balance`) and `proxy-providers` (`health-check.lazy`) now default to `lazy: true` instead of `false` when `lazy` is omitted, matching upstream mihomo and preventing immediate startup probe storms across all nodes from tripping upstream subscription IP/device connection limits. Set `health-check-lazy: false` at the top level (or `lazy: false` per group/provider) to restore eager probing.
- **OpenWrt packages use the system allocator:** OpenWrt `.ipk`/`.apk` binaries are now built with `--no-default-features --features full`, leaving out the default `alloc-mimalloc` feature; desktop/standalone Linux release binaries keep `mimalloc` by default. On 64-512 MiB routers musl `mallocng` avoids mimalloc's higher idle/steady RSS, while `alloc-mimalloc` remains available as an explicit build feature.

### Fixed

- **TUIC v5 UDP interop, zero-copy split TCP upload, and orphan stream eviction (#1287):** Accepted server-initiated unidirectional QUIC stream UDP replies in `native` mode, added lock-free zero-copy split TCP upload halves (`DuplexReadHalf` / `DuplexWriteHalf`), hardened 16-bit `packet_id` UDP fragment wraparound and conflict recovery, propagated per-packet payload-budget errors in `native` mode, and bounded shutdown-pending orphaned streams with a 2 s grace window.
- **Discard invalid HTTPS script edits as a unit.** A rejected URL, status, header or body keeps the original request or response available for forwarding, including when a script tried to reply locally.
- **Trigger immediate initial and post-idle probes on first real traffic for `lazy: true` groups:** Automatic proxy groups (`url-test`, `fallback`, `load-balance`) with `lazy: true` now arm a one-shot wake (`Proxy::set_lazy_wake`) while waiting for initial traffic or after skipping an idle scheduled tick, so the first real user dial wakes the group's health-check loop immediately instead of waiting a full `interval` before measuring delays and selecting the fastest/healthy node. Idle groups and housekeeping/internal traffic remain silent, and eager (`lazy: false`) groups are unaffected.
- **Enforce a single timeout deadline in Hysteria2 and TUIC v5 `tcp_connect` and evict finished TUIC streams immediately after FIN:** `ReconnectableClient::tcp_connect` and `TuicClient::tcp_connect` now share one `timeout_at` deadline across command admission and `wait_connected()` instead of applying two separate timeouts, and the TUIC driver runs `cleanup_streams` after `pump_writes` so streams that just sent their final FIN transition to idle immediately without waiting for a peer ACK wakeup.
- **Accelerate automatic proxy-group recovery from all-dead state and nested groups (#1266):** Added throttled on-demand probe waking (`Proxy::probe_wake`) from `DialFailureTracker` escalation, all-dead member failures, and all-dead `load-balance` `NoProxyAvailable` dials (rate-limited by a 10 s cooldown, re-bound across `PUT /configs` route swaps via `TunnelInner::proxies_epoch`), exponential all-dead retry backoff (`10 s → 20 s → 40 s → … → interval`, gated on traffic for `lazy: true` groups), immediate bottom-up parent-group waking when a child automatic group transitions `0 → >0` alive, and cold-path round-robin / unblocked member exploration in `FallbackGroup` while every member is marked dead so live traffic does not stay pinned to a dead or blocked `member[0]`.
- **Enforce AnyTLS `idle-session-timeout` on `SessionPool` checkout (#1239):** `PoolInner::pop_idle_locked` now evicts and closes expired idle sessions instead of reusing them until the next `idle-session-check-interval` sweep tick, preventing 0-RTT streams from opening onto stale sessions past `idle-session-timeout` while preserving the `min-idle-session` newest-session retention floor and evicting surplus expired burst sessions immediately.
- **Reclaim idle Hysteria2 and TUIC v5 QUIC connections instead of keeping them alive indefinitely:** Gated Hysteria2's 10 s ACK-eliciting keepalive and TUIC v5's `heartbeat-interval` datagrams on active work (open TCP streams, UDP sessions, or pending TUIC control/UDP commands) and added a graceful idle-close grace window (`25 s` for Hysteria2, below its 30 s QUIC `max_idle_timeout`; `30 s` for TUIC v5, below its 60 s `max_idle_timeout`, preserving cached 0-RTT session tickets). Once idle past the grace window, each driver sends an explicit `CONNECTION_CLOSE(0, "idle")` so servers can release session/device-limit slots immediately and frees its UDP socket and task, while `ReconnectableClient` and `TuicClient` transparently retry a concurrent dial that races the idle-close boundary.
- **Protocol, transport, listener, and config hardening (#1240–#1263):** Hardened WireGuard, VLESS, Shadowsocks, RestLS/JLS, Shadow-TLS, kcptun, AnyTLS, Hysteria2, MASQUE, TrustTunnel, ECH, Mux, and WebSocket state machines, half-close/shutdown handling, geodata and `external-ui` path confinement, credential redaction, and durable fake-IP shutdown persistence (#1254).

## [0.33.3] - 2026-12-23

This release ships the prebuilt GitHub Release binaries and OpenWrt `.ipk`/`.apk` packages covering all `0.33.2` engine and security updates (`maxminddb` `0.31.0` for `RUSTSEC-2026-0712`, WireGuard outbound sleep/resume & DDNS endpoint recovery `#1230`, AnyTLS late `SYNACK` log downgrade `#1226`, health-check dead-member log deduplication `#1225`, and TProxy/HTTP/UDP dial-error outbound context `#1224`), whose `v0.33.2` GitHub Release artifact assembly was skipped due to the Alpine CDN `apk-tools-static` rotation fixed below.

### Fixed

- **Eliminate rolling-CDN 404 failures in OpenWrt `.apk` (`apk-tools` v3) release and CI packaging:** Replaced the hardcoded per-revision `apk-tools-static` filename pin in `openwrt/install-apk-tools.sh` (which broke GitHub Release binary/package assembly for `v0.33.2` when Alpine `v3.24` rotated `3.0.12-r0` off its CDN) with dynamic resolution via `APKINDEX.tar.gz` backed by end-to-end RSA signature, control-stream checksum, and `.PKGINFO` `datahash` verification against pinned official Alpine `x86_64` and `aarch64` signing keys across redundant mirrors, and widened `offline_config_test` subprocess completion headroom for `llvm-cov` parallel cold starts (#1234).

## [0.33.2] - 2026-12-23

### Security

- **Upgrade `maxminddb` from `0.27.3` to `0.31.0` (`RUSTSEC-2026-0712` / `GHSA-hj94-g986-h9r7`):** Bounds decoded value counts and string/byte expansion when parsing GeoIP / GeoLite2-ASN `.mmdb` databases so a crafted database with cyclic or amplification pointer graphs fails closed with `MaxMindDbError::ResourceLimit` instead of exhausting CPU or memory during `CountryIndex` / `AsnIndex` builds or `fallback-filter.geoip` lookups.

### Fixed

- **Recover WireGuard outbound endpoints automatically after sleep/resume, interface migration, or DDNS rotation:** Connected `BridgedEndpoint` sockets now terminate their TX/RX bridge on local route/interface/socket-death send errors (`ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH`, `EHOSTDOWN`, `EADDRNOTAVAIL`, `ENETRESET`, `ENOTCONN`, `EPIPE`, `EBADF`, `ENXIO`, and Windows `WSA*` equivalents) while keeping unconnected server listeners and per-datagram `EMSGSIZE`/`ENOBUFS`/ICMP/`PermissionDenied` errors non-terminal; `WgPump` now exits cleanly on `ConnectionExpired` and after three consecutive unanswered `REKEY_TIMEOUT` handshake retries (tracked across both timer and packet-pressure resends) before servicing parked wake-up mailbox requests so `ensure_pump()` re-resolves `server` and binds a fresh UDP socket on the active interface; and `WireGuardCore` transparently respawns once when a reused pre-sleep pump stops before answering a concurrent wake-up dial or UDP bind (#1230).
- **Downgrade late AnyTLS `SYNACK` logs for locally closed client streams from `WARN` to `DEBUG`:** Client `Command::SynAck` frames arriving after a locally opened stream (`1 <= stream_id < next_id`) was already closed and evicted (such as after a health-check probe timeout) now log `[Session] Received late SYNACK for closed stream <id>` at `DEBUG` instead of `WARN`, while keeping `WARN` for invalid or unallocated stream IDs (`0` or `>= next_id`) and preserving `syn_watchdog` disarming (#1226).
- **Deduplicate and downgrade repeated `WARN` logs for persistently dead health-check members:** Demoted per-probe `url_test` and `check_chain` failure logs from `WARN` to `DEBUG`, propagated probe failure reasons through `SweptMember::error`, and tracked per-group member liveness transitions in `run_health_check_loop` so a dead member logs `WARN` (`health-check: <group> / <member> is dead (<reason>)`) once on transition to dead, `DEBUG` on consecutive dead ticks (including across `proxy-provider` node rebuilds), and `INFO` (`health-check: <group> / <member> recovered (<delay>ms)`) upon recovery (#1225).
- **Target and outbound/picked-member context in TProxy, plain-HTTP, and UDP dial-error warnings:** Unified the remaining `WARN`-level outbound dial-error logs across `handle_tproxy_flow` (`TProxy <dst> dial error using <outbound / group → member>: <err>`), plain-HTTP `handle_http` (`HTTP <dst> dial error using <outbound / group → member>: <err>`, using post-pipeline `metadata.remote_address()`), and `handle_udp` (`UDP dial error for <src> -> <dst> using <outbound / group → member>: <err>`) via `watch_dial_pick` and `meow_tunnel::DialVia`, matching `route_inbound_tcp` under `log-level: warn` (#1224).

## [0.33.1] - 2026-12-21

### Added

- **AnyTLS outbound session-pool configuration, upstream-aligned defaults, and lazy idle reaper:** `type: anytls` outbounds now parse, validate, and honor `idle-session-check-interval` (default `30`s, `0` → `30`s), `idle-session-timeout` (default `30`s, `0` → `30`s), `min-idle-session` (default `0`), and `disable-reuse` (default `false`); `SessionPoolConfig::default()` now matches upstream `anytls-go` / mihomo (`idle_timeout = 30s`, `min_idle_sessions = 0`, preventing 60-second `url-test` delay sawtooth oscillation and permanent idle socket retention); the pool cleanup timer now spawns lazily only while sessions sit in `idle` (eliminating per-node background timer tasks on standby provider nodes and `disable-reuse: true` outbounds, and removing the Tokio reactor requirement during adapter construction); and client heartbeat liveness deadlines are decoupled from `idle_timeout` so `idle-session-timeout <= idle-session-check-interval` never falsely closes active streams (#1217).

### Changed

- **Headless CLI defaults `logbook` and `traffic-ledger` to disabled when no `external-controller` is configured:** When `logbook.enable` or `traffic-ledger.enable` is omitted in the standalone `meow` CLI, each store now defaults independently to `true` only when at least one servable `external-controller*` endpoint is configured at startup (via YAML or `--ext-ctl*`, accounting for platform gates and `api-tls`) and `false` when running headless, preventing unintended 62-day multi-user destination logging, read-only filesystem startup warnings under hardened `systemd` units, and idle SQLite writer / app-lookup threads on headless server nodes while preserving explicit `enable: true|false` overrides and library / mobile FFI embedder defaults (#1218).

### Fixed

- **WireGuard session-expiry timer log levels:** Downgraded passive 540-second idle session key expiry (`CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)`) in `meow-wireguard` from `ERROR` to `DEBUG` so idle or disconnected inbound peers no longer emit false-positive error logs under `log-level: warn` or `log-level: error`, and downgraded unanswered 90-second handshake retry exhaustion (`CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)`) from `ERROR` to `WARN` to match `HANDSHAKE(REKEY_TIMEOUT)` (#1219).

## [0.33.0] - 2026-12-21

### Added

- **Per-node in-tunnel DNS for `type: wireguard` outbounds:** Configured `dns:` upstreams on a WireGuard node now resolve destination hostnames inside that node's userspace `smoltcp` stack over the encrypted tunnel (supporting UDP, TCP with automatic `TC=1` retry, DoT, DoH, and DoQ/DoH3 when `dns-quic` is enabled, plus two-tier in-tunnel bootstrap for hostname upstreams paired with an IP-literal sibling), overriding locally pre-resolved rule-scan IPs while preserving `redir-host` reverse-mapped targets, operating independently of `udp: false`, and clarifying the 2×2 `(remote-dns-resolve, dns)` contract in validation and documentation (#1195).

- **Server-node egress isolation, inbound loopback/IMDS guards, per-listener client ACLs, and subscription rule-zone hardening:** Added `allow-inbound-loopback` (default `false`, blocking non-local inbound and WireGuard direct dials to loopback, link-local, unspecified, and cloud IMDS targets while exempting local-origin TUN/TProxy and host-loopback proxy clients), global `disallow-inbound-private` and per-listener `listeners[].disallow-private` (live hot-reloadable private/non-global and host-interface self-IP egress isolation across TCP and UDP), per-listener outer peer ACLs (`client-allowed-ips` / `client-disallowed-ips`) and live-reloaded `LanAcl` across all socket listeners and `DnsServer`, `subscriptions[].prepend-rules` (`bool`, default `true`) maintaining a deterministic 4-zone rule layout so remote feeds cannot override local non-`MATCH` guard rules when `prepend-rules: false`, remote `type: http` proxy-provider external SIP003 plugin quarantine, unauthenticated non-loopback `external-controller` API rejection (`401 Unauthorized`), and safer OpenWrt default `config.yaml` bindings (#1197, #1201).

- **`POST /upgrade/ui` in-place external dashboard upgrade:** Implemented mihomo-compatible authenticated `POST /upgrade/ui` (behind `external-ui-download` in `full` / release builds; returns `501` in `minimal`), downloading `external-ui-url` (or falling back to `metacubexd` when omitted) through the live tunnel routing table and atomically replacing `external-ui` via sibling staging with backup rollback (#1199).

- **Upgraded built-in console UI and `POST /rules/append` `position` placement:** Modernized the built-in `/ui/` dashboard (adaptive cat brand icon and favicon, mobile-responsive layout, live TUN status and toggle via `PATCH /configs`, 100-row paginated/searchable Rules table with drag-and-drop, filterable Connections tab with single/close-all actions, active-tab live `WS /logs?format=structured` viewer, and interactive DNS lookup + DNS/FakeIP cache flush controls) and added optional `position` (`"before-match" | "top" | "bottom"`, default `"bottom"`) to `POST /rules/append` (#1196, #1198).

### Fixed

- **Proxy provider health checks:** `health-check.lazy: true` now skips periodic checks while a provider is idle. Startup and member replacement still trigger a sweep, with a single check for the initial population. Omitting `lazy` keeps periodic checks eager (#1207).

- **OS/system DNS fallback when `dns:` is omitted or `dns.enable: false`:** Replaced the hardcoded `8.8.8.8:53` fallback resolver with `Resolver::new_system` / `Resolver::resolve_ips_system` (consulting static `hosts:` first when `use-hosts` is enabled, delegating to OS/platform resolution on standard hosts, and switching to protected `DnsClient::system` when TUN, routing-mark, or socket-protector hooks are active) across `DIRECT`, `COMPATIBLE`, `Tunnel` IP-rule pre-resolution, `MasqueAdapter`, and `WireGuardAdapter` (#1215, fixes #1211).

- **`chain-health` diagnostics and chained-outbound sweeps colliding with landing-server self-dial isolation:** `GET /proxies/{name}/chain-health` (`diagnose_chain`, now also accepting `chain-url` / `chain_url` and inheriting `dialer`'s group `chain-url`) and `sweep_members` / `sweep_member` on `dialer-proxy`-chained group members now apply `resolve_chain_probe_url` on two-hop `[member, owner]` legs while keeping single-hop member probes on `(url, expected)` verbatim, preventing landing-targeted probe URLs from triggering `disallow-inbound-private` self-dial rejections, false `inconclusive` verdicts, or passive dead-mark strikes (#1210).

- **Host interface self-IP blocking under `disallow-inbound-private` and `listeners[].disallow-private` when `allow-inbound-loopback: true`:** `LocalTargetGuard::check` in `DirectAdapter` now unconditionally rejects host-owned interface addresses (`HostAddrCache::contains`, including public/global NIC IPv4, IPv4-mapped IPv6, and IPv6 addresses) across TCP and UDP whenever private/self-dial isolation is active, preventing inbound flows from reaching services bound to the host's public interface IPs on hybrid gateways that set `allow-inbound-loopback: true` (#1209).

- **DNS `reverse_lookup` cache snooping scoped to transparent inbounds and mapping mode:** Outside `dns.fake-ip-range`, `TunnelInner` (`pre_handle_metadata`, `prefill_inbound_host`, and `needs_sniffed_name`) and all listener pre-sniff paths now consult `DnsCache::reverse` only when `dns.enable` is active, `dns.enhanced-mode` enables mapping (`redir-host` or `fake-ip`), and the inbound is a transparent capture listener (`ConnType::Tun`, `Redir`, or `TProxy`), preventing cross-client / cross-tenant domain spoofing on bare-IP connections over explicit proxies (`SOCKS5`, `HTTP`, `Mixed`) and server inbounds (`VLESS`, `AnyTLS`, `Shadowsocks`, `WireGuard`) as well as stale cache short-circuiting of `sniffer.parse-pure-ip` under `enhanced-mode: normal`; Fake-IP range resolution remains active across all inbounds when `dns.enable` is true, and `override-destination: true` resets `DnsMode::Mapping` to `DnsMode::Normal` when overriding a snooped hostname with a distinct sniffed name (#1208).

- **`dialer-proxy` chain probes colliding with landing-server self-dial isolation:** When an automatic transit group (`url-test`, `fallback`, `load-balance`) sets `url` to an endpoint on the chained landing server itself to measure real `transit -> landing` RTT, active `[member, owner]` chain probes (`probe_chain_targets`) now automatically fall back to `https://www.gstatic.com/generate_204` (resetting the probe's `expected-status` to 2xx) instead of asking the landing server to self-dial its own NIC address under `disallow-inbound-private: true`, and `proxy-groups:` now accepts an optional `chain-url` override (#1204).
- **Inbound REALITY `require-x25519mlkem768` enforcement under `mimic.mode: dial-first` and post-quantum hardening:** Propagated `require-x25519mlkem768` through `AuthenticatedMirrorContext`, `mirror_profile`, `TargetFlightScanner`, and `prepare_mirrored_upload` so default `dial-first` mirroring cover-relays to `dest` (`unsupported_group`) instead of completing a classical `X25519` session when `dest` does not negotiate `X25519MLKEM768`; made non-boolean `reality-opts.support-x25519mlkem768` values a hard parse error; clarified inbound WireGuard `peers:` `preshared-key` naming in documentation; and added `Zeroizing` key erasure, single-allocation hybrid ClientHello serialization, `kex` debug logging, and pure-Rust `X25519MLKEM768` end-to-end tests for `restls` and `jls` (#1194).
- **TUN TCP reuse of a recently closed port:** when the remote side closed first, the lwIP TUN stack held the 4-tuple in TIME_WAIT for 2·MSL (about two minutes) and answered a client's new SYN on the same source port with the old ACK, so the new connection timed out until the entry expired. A bare SYN whose sequence number is strictly above the old receive point now replaces the TIME_WAIT entry (RFC 6191 without timestamps); stale, equal, older or data-bearing segments keep the TIME_WAIT protection (#1200).

## [0.32.0] - 2026-12-17

### Added

- `dns.fake-ip-filter` now accepts mihomo domain-set imports (`rule-set:name` and `geosite:name`, comma-separated names allowed) in `blacklist` and `whitelist` modes, so filters such as `rule-set:ads,private,cn` match the imported sets instead of sitting dead. Missing or `ipcidr` rule-set providers are hard errors, `classical` providers warn and match their domain rules, and rule-set membership follows provider refreshes (#1170).
- `proxy-providers:` now supports `type: inline` with an embedded `payload:`
  list of proxy mappings (reporting `vehicleType: "Inline"` in
  `/providers/proxies`, validating synchronously under `-t` and `strict: true`,
  treating `PUT /providers/proxies/{name}` as a no-op, and rejecting non-zero
  `interval:` per ADR-0002, matching `rule-providers`) (#1147).
- **`external-ui-download` enabled in `full` / release builds:** Configuring `external-ui-url` now automatically downloads and extracts third-party dashboards (stripping common GitHub archive top-level directories) into `external-ui` / `external-ui-name` when the target directory is absent or empty. `minimal` builds continue to exclude it under ADR-0007 binary-size caps, and mobile targets keep it compile-time disabled (#1192).

### Changed

- **Data-plane and server-inbound throughput/latency optimizations:** Added lock-free `ProxyConn` read/write splitting with general Phase-2 dual-task relay (#1184), plain VLESS header coalescing and owned-TCP `splice(2)` (#1172), adaptive TLS/REALITY read-ahead with write batching and bulk multi-record reads (#1173, #1177), Shadowsocks AEAD bulk alignment with `WriteBytes` chaining and recycled relay slabs (#1182, #1183), and AnyTLS client/server hot-path improvements including unified session I/O, zero-copy wire frames, server TLS buffering, non-blocking `SynAck`, closing-session reuse, and reduced per-stream timer/waker churn (#1174, #1176, #1181, #1190).

### Fixed

- **Linux memory reclaim and THP mitigation:** Enabled `mimalloc` (`v2`, `no_thp`) across all Linux builds (glibc and musl) and added idle worker memory reclaim to prevent steady-state RSS growth under sustained connection churn (#1179, fixes #1171, #1156).
- **Local `external-ui` deployment and mihomo compatibility:** Fixed blank-page failures on dashboards with relative asset paths (such as `metacubexd`) by redirecting `/ui` → `/ui/` and preserving the `/ui` mount prefix on subdirectory redirects, resolved relative `external-ui` paths against `-d` / the config directory instead of process CWD, kept `external-ui-name` separate under `/ui/` with a mihomo-compatible directory index when no root `index.html` or default subdirectory matches, and fixed `/ui/` on the built-in panel fallback (#1192, fixes #1185).
- Fixed `armv7-unknown-linux-gnueabihf` zigbuild binaries linking against a missing `libatomic.so` (#1180).

## [0.31.3] - 2026-12-15

### Fixed

- Saving runtime configuration changes (`POST /api/config/save` and subscription auto-saves) now preserves out-of-band edits made directly to `config.yaml` on disk (such as extra `listeners:` entries on OpenWrt) via a SHA-256 baseline check and field-level three-way merge, omits unset `Option` keys instead of writing `: null`, and normalizes legacy `listeners: null` entries in `luci-app-meow` (#1165, #1168).
- Restarting the lwIP TUN listener now releases old TCP connections so new connections can reuse the same addresses and ports (#1166).
- The lwIP TUN listener now keeps queued UDP replies when TCP output temporarily leaves too few slots for a complete reply, and closes the egress channel before signaling `core_done` on teardown (#1167).

## [0.31.2] - 2026-12-13

### Added

- Live UDP flows now appear in `/connections` with their matching rule, proxy chain and bidirectional traffic counts. The controller can close a single UDP flow or all connections.

- **OpenWrt low-memory preset and runtime environment passthrough:** `/etc/config/meow` (`config meow 'main'`) now supports `option low_memory '1'` (`MIMALLOC_ALLOW_THP=0`, `MIMALLOC_PURGE_DELAY=0`, `MIMALLOC_GENERIC_COLLECT=100`, also exposed in LuCI under **Settings → Service → Advanced → Low-memory mode**) and strictly allowlisted `list env 'KEY=VALUE'` overrides (`TOKIO_WORKER_THREADS` and numeric `MIMALLOC_*` tuning options) wired into `procd_set_param env`, with low-memory router tuning documented in `docs/openwrt.md` (#1156).
- TUN `route-exclude-address` accepts destination CIDRs for Linux global policy routing. Exclusions that overlap TUN subnets or fake-IP pools fail validation.

### Changed

- DNS policy matches now take precedence over fallback filtering by default. Set `nameserver-policy-exclusive: false` to retain the previous behavior.

- **Two-hop SOCKS5/HTTP TCP and UDP data-plane acceleration:** TCP relays use a two-phase zero-allocation stack `poll_fn` path promoting sustained streams to `64 KiB` split copies or Linux/Android `splice(2)` owned-TCP relays, plain `Socks5Adapter` and `HttpAdapter` connections hand raw `TcpStream`s directly to the relay without box indirection, mixed/SOCKS5/HTTP handshakes share a single deadline over a stack `HandshakeBuf` feeding `sniff_with_prefix`, and SOCKS5 UDP uses vectored `sendmsg` framing, in-place `64 KiB` reply headers, enlarged `SO_RCVBUF`, and poll-based `PollPacketConn` dispatch (#1160).

- **Workspace dependency deduplication:** Pruned unused `trust-dns-resolver`, `once_cell`, `md5`, and duplicate `rcgen` dependencies from `meow-anytls`, upgraded workspace `socket2` to `0.6` and `meow-lwip` `thiserror` to `2`, unified workspace dependency inheritance, and gated `meow-proxy` `hex` to the features that use it, removing 28 packages from `Cargo.lock` (#1162).

### Fixed

- HTTP health-check status errors report the received status and the accepted range or codes.

- **AnyTLS:** Reap expired idle sessions when more recently returned sessions already satisfy the pool minimum (#1154).

- Dual-stack `tproxy` TCP listeners (`transparent: true` on IPv6/wildcard addresses) now set both `IP_TRANSPARENT` and `IPV6_TRANSPARENT` so IPv4-mapped flows match `-m socket --transparent`, explicit `sniffer:` blocks (including `enable: false` or an empty `sniffer:` block) disable deprecated `tproxy-sni`/`enable_sni` sniffing on `TProxyListener`, and UDP TPROXY opens per-flow `(client, orig_dst)` connected bidirectional transparent sockets so host-originated and subsequent 4-tuple datagrams relay reliably (#1153).

- On Linux, a wildcard DNS listener now replies to UDP queries from the local
  address that received each query. This prevents timeouts on hosts with
  multiple addresses and when a port redirect needs to undo the translation.

## [0.31.1] - 2026-12-11

### Fixed

- `/connections` reports the sniffed hostname in `metadata.sniffHost` for tracked TCP flows.

- The TCP sniffer now recognizes both TLS SNI and HTTP Host when their
  configured port lists overlap. Within the sniff window it also recognizes
  ClientHellos spanning TLS records and HTTP Host headers arriving in later reads.

- AnyTLS no longer logs peer disconnects (`ConnectionReset`,
  `ConnectionAborted`, `BrokenPipe`, or session close on writer/heartbeat
  paths) as `ERROR`; they are logged at `debug` while still closing the
  session as before.

- Non-empty unreachable domain payloads in `rules:` and `sub-rules:` (such as
  raw non-ASCII domain strings) now warn and load when `strict` is omitted,
  instead of failing config validation by default. Malformed rules, unknown
  rule types or `RULE-SET` references, and empty domain payloads remain hard
  errors unless `strict: false` is set, and `strict: true` still rejects dead
  domain payloads. (#1143)

- Proxy providers now advance `updatedAt` (and update the HTTP provider cache
  file `mtime`) after a successful refresh whose payload is unchanged, while
  still skipping node re-parsing and adapter rebuilds. (#1142)

- `url-test` groups used as a `dialer-proxy` front hop now apply `tolerance` to
  a target's current carrier, switching when another alive, unblocked member
  beats it by more than `tolerance` instead of pinning the carrier
  unconditionally while alive and unblocked. (#1135)

## [0.31.0] - 2026-12-10

### Added

- `--pin-routing-mark` (Linux) keeps the configured `routing-mark` fixed
  until exit, as meow's managed tproxy rules already do, for deployments whose
  own firewall rules exempt that mark. A reload that would change it is
  refused until restart.

- Accept `system` and `system://` DNS upstreams, including the legacy
  `dhcp://system` spelling. Hosts can supply the OS network’s recursive server
  list. System queries use normal DNS over UDP with TCP retry on truncation.

- `dns.respect-rules` — mihomo's key, now honoured: every nameserver entry
  without an explicit `?proxy=`/`#PROXY` tag dials through the tunnel's rule
  engine, with the rules matched against the upstream DNS server itself
  (`metadata.type = inner`), exactly as mihomo's `DNSDialer` does.
  `proxy-server-nameserver` is required (mihomo parity) and is the resolver
  that keeps a rule-routed DNS dial from re-entering itself; the node policy,
  `proxy-server-nameserver`, and `direct-nameserver` are themselves never
  rule-routed. An explicit tag still wins; hostname
  upstreams are resolved per dial through the `default-nameserver` bootstrap resolver (dual-stack regardless of `ipv6`; a hostname upstream with an empty `default-nameserver` fails validation at load — no system-DNS fallback, since dial-time resolution could re-enter meow's own listener), keeping
  the name for `DOMAIN` rules while the address feeds `IP-CIDR`/`GEOIP`; a
  UDP upstream keeps its UDP associate (a hostname target rides the adapter's
  write target) instead of silently being re-framed as TCP, and `NETWORK`
  rules match the upstream transport. The resolver holds a forwarding cell that the
  application fills with a weak-handle dialer *after* the route swap, so
  rule/proxy edits apply per dial while a dial landing mid-commit fails closed
  instead of reading the old rule table.
- Proxy-provider payloads that are not YAML are retried as share-link
  lists: the body is base64-decoded when needed and each line is parsed as
  `ss://`, `vmess://`, `vless://`, `trojan://`, `hysteria2://`/`hy2://` or
  `anytls://`. Airports key their response format on the request's
  `User-Agent`, so a config setting `global-ua: "mihomo"` used to end up
  with an empty provider on feeds that answer with links; mihomo reaches
  the same nodes through `convert.ConvertsV2Ray`. Unsupported schemes and
  malformed lines are skipped with a warning, and a body with no usable
  link keeps the provider's last-good generation.

- `proxy-providers.*.override` now applies mihomo's `OverrideSchema` field
  set instead of only `dialer-proxy`: `additional-prefix`,
  `additional-suffix`, `udp`, `tfo`, `mptcp`, `skip-cert-verify`,
  `up`/`down`, `name-cert-verify`, `interface-name`, `ip-version` and
  `routing-mark` are written into every member's mapping after the name
  filters and before parsing, so airport configs that prefix node names or
  force `skip-cert-verify` behave as they do on mihomo. `udp-over-tcp`,
  `proxy-name` and `override-expr` still warn and skip, and a wrongly-typed
  value fails the provider build.

- Internal HTTPS downloads (proxy/rule providers, subscriptions, geodata,
  external UI) now trust Mozilla roots plus native CAs already installed
  for the meow process, matching mihomo's default SystemCertPool. Set
  `MEOW_HTTP_SYSTEM_CA=false` (exact, case-sensitive) to restore
  Mozilla-only. Unset or `true` keeps the default; any other value warns
  once and falls back to Mozilla + native. Hostname and chain verification
  stay on; outbound proxy TLS is unchanged. (#1031)

### Changed

- Unversioned `client-fingerprint` values `safari`, `ios` and `edge` also lead with `X25519MLKEM768`. `safari16`, `ios14` and `edge85` keep the historical lists. `android` stays the OkHttp parrot. `random` draws only chrome, safari, ios and firefox, so every draw offers the hybrid group. shadow-tls v2 still strips it afterwards. REALITY's own ClientHello encoder is unchanged: the hybrid share there is still `support-x25519mlkem768`.
- `client-fingerprint: chrome` and `firefox` offer `X25519MLKEM768` ahead of the classical groups. `chrome120` and `firefox120` keep the historical lists. shadow-tls v2 still removes the hybrid group after the profile is chosen, including `random`, and keeps the rest of that profile's group list.
- REALITY `support-x25519mlkem768` now defaults to on when the key is omitted or null. Current Xray servers divert a hello that lacks the hybrid share; set `false` for a server that rejects it. A non-boolean value stays off.
- restls and jls ClientHellos offer `X25519MLKEM768` ahead of X25519, P-256 and P-384. A peer that selects the hybrid group completes it; a peer that only knows the classical groups still selects one of those shares. HelloRetryRequest is still rejected.
- Cloudflare WARP WireGuard cannot set a custom pre-shared key, so that path stays pure X25519. `type: masque` is the WARP outbound whose QUIC session key is BoringSSL's default hybrid group; the P-256 key there is only the client certificate.
- Completed BoringSSL and REALITY handshakes log the negotiated group name (`kex`) at debug, so a classical group is visible without a packet capture. QUIC does not: quiche keeps BoringSSL's default groups but does not expose the negotiated name.
- Inbound VLESS `reality-config.require-x25519mlkem768` (default `false`) admits only a usable X25519MLKEM768 share when set. Other hellos, including a valid classical REALITY client, are cover-relayed instead of completing a session.
- VLESS `reality-opts.mldsa65-verify` checks the server's ML-DSA-65 handshake signature. Absent, the REALITY HMAC check is unchanged. Present, a missing or mismatched signature fails the handshake. Share links copy `pqv` into this field; a `pqv` on a non-REALITY link is rejected instead of being dropped.

- **Breaking:** omitted `strict` now uses strict admission for operator-authored routing policy. Malformed or unknown `rules:` entries, unresolved `RULE-SET` references (including nested/logic uses), defective dead-domain or accidental match-all domain payloads, strict-checked `sub-rules:` defects, and malformed local `file:`/`inline:` rule-provider entries now fail config validation instead of being silently skipped. Set `strict: false` explicitly to retain the previous lenient rule behavior. This split does not broaden default strictness for proxies, DNS, provider definitions, remote HTTP payloads/caches, subscriptions, or subscription-contributed rules; `strict: true` keeps its existing broader opt-in meaning. `PUT /configs?force=true` may still degrade unrelated defects, but it no longer persists a candidate whose rules violate the policy that candidate declares, and rejected reloads leave the committed document and live routing untouched. Rule diagnostics now name the source, original one-based item number, quoted item, provider/file, and underlying reason. (#1062)

### Fixed

- `ech-opts.enable: true` no longer falls back to a cleartext ClientHello. A DNS miss keeps the node loaded and fails its dials; an inline list with no HPKE suite this client can offer is rejected, including a server's `retry_configs`. Trojan, VMess, HTTP and SOCKS5 TLS honor the option. REALITY still ignores it, because that handshake's SNI is a public cover name.

- Direct UDP and `system` DNS queries now keep the socket factory selected
  for the UDP exchange when a truncated response triggers a TCP retry.

- Resolve cold proxy server hostnames through applicable unproxied DNS
  upstreams before falling back to system DNS during a DNS-via-proxy dial.
- SOCKS5 and TUN UDP now route by hostname without a local DNS lookup when
  a rule matches by name and the outbound can carry it. Reached IP rules
  still resolve, and DIRECT resolves at dial time. Literal retries keep the
  selected group member and also handle refusals from `dialer-proxy`.
  SOCKS5 UDP honors static `hosts:` address overrides, restores the admitted
  FakeIP in replies, and uses the request hostname when a name-bound reply
  supplies only a wildcard source.

- Accept quoted decimal outbound proxy ports in static nodes and providers, with separate diagnostics for missing, invalid, and out-of-range values.

- Use the requested destination port when the vendored `meow-anytls`
  server reuses a cached DNS address: entries key on the bare hostname
  but carry the populating lookup's port, so a same-host request at a
  different destination port used to dial that first lookup's port.
  This is the vendored-server path only (embedded test fixtures and
  downstream `meow-anytls` crate consumers) — meow's production AnyTLS
  inbound terminates in the listener and resolves through the tunnel,
  so its behavior is unchanged. (#1058)

- TUN UDP flows admitted before an outbound reset are cancelled even if their tasks have not started.
- SOCKS5 UDP replies from the address a fake-IP destination resolved to
  carry that fake IP as their source again, as in mihomo, so clients with a
  connected UDP socket accept them.
- SOCKS5 UDP outbound resets cancel pending DNS, route selection and dials for already admitted destinations.
- AnyTLS outbound sessions are exclusively checked out per concurrent
  stream (matching anytls-go/mihomo/sing-anytls). Concurrent streams
  each use their own TLS session; a healthy session still returns to
  idle for sequential reuse and skips the handshake. Dropping a
  checkout closes that session; off-runtime Drop and aborted idle
  cleanup still close the transport; `close().await` returns only
  after the session is idle again. (#1015)

- Internal HTTP downloads share their connect deadline with the outbound
  dial, so an unresponsive address leaves time to try later candidates.

- `proxy-providers.*.filter` / `exclude-filter` and the group-level fields
  of the same name now compile with `fancy-regex`, which supports the
  look-around assertions mihomo accepts. A config using the common airport
  idiom `^(?!.*(剩余流量|到期|官网))` used to fail its provider build — the
  provider and every group depending on it then vanished from the runtime
  registry while the rules still pointed at them, so the traffic fell
  through to `MATCH`/DIRECT. Plain patterns keep the linear-time `regex`
  path; an evaluation-time backtracking failure is logged and treated as a
  non-match.

- `authentication: [""]` no longer fails the whole config. The stock mihomo
  template leaves the field as a placeholder to fill in when a password is
  set, and mihomo accepts the empty entry; the ADR-0002 Class A rule read it
  as a missing-colon typo and rejected the config at load, which surfaced in
  the app as a failed first sync with an empty profile list. An entry that is
  empty after trimming is now skipped — it carries no credential, so the
  result equals an empty list. A non-empty entry without a colon is still a
  hard error.

## [0.30.0] - 2026-11-26

### Added

- `global-client-fingerprint` and `global-ua` — mihomo's two top-level
  globals (issue #974). `global-client-fingerprint` is the default uTLS
  ClientHello profile for `proxies:`/`proxy-providers:` nodes omitting
  `client-fingerprint`: the node value wins, an omitted or empty value
  inherits the global, and an explicit `none` opts out — under
  VLESS+REALITY the literal `none` passes through to the
  warn-and-Chrome fallback, matching upstream — and an unsupported name
  warns once per rebuild and degrades to the TLS backend's defaults. The
  value is config-threaded, not a process global: it is baked into the
  adapters at parse, so a `PUT /configs` change rebuilds inheriting
  nodes, and a changed global fails provider identity so provider feeds
  re-parse too. `global-ua` overrides the `User-Agent` internal HTTP
  fetches (providers, subscriptions, geodata, external-ui) and latency
  probes send — `clash.meta/<version>` by default, `""` clears, and a
  request-supplied `User-Agent` still wins. Values carrying CR/LF/NUL or
  other control bytes are rejected at admission; a rejected `PUT`/`PATCH`
  candidate never mutates the live override. `PATCH /configs` applies
  `global-ua` immediately and `GET /configs` reports both keys.

- **WireGuard outbound** (`type: wireguard`) — userspace WireGuard via a vendored
  patch of `boringtun 0.7.1` (ring replaced by workspace RustCrypto crates) over
  smoltcp; full mihomo config surface except `dns` (Phase-1: ignored) and
  `amnezia-wg-option` (Phase-1: rejected); `dialer-proxy` supported — the
  endpoint's UDP transport rides the front's UDP association (UDP-capable
  fronts only; a TCP-only front fails the bind at dial time, never a silent
  direct egress); standard WG servers, Cloudflare WARP `reserved` field,
  persistent-keepalive, `remote-dns-resolve`, routing-loop prevention under
  `tun.auto-route`. Behind the `wireguard` feature; included in `full`,
  excluded from `minimal`. (#899)

- **WireGuard inbound** (`listeners: - type: wireguard`) — meow as a static
  multi-peer WireGuard *server*: authenticated responder handshakes via the
  same vendored boringtun, per-peer `receiver_idx >> 8` demux, endpoint
  roaming on ACL-admitted inner packets, `allowed-ips` inner-source ACLs
  (v4/v6), optional `preshared-key` and WARP-style `reserved` bytes. Inner
  TCP terminates in a lazy smoltcp AnyIP listen pool and routes through
  `route_inbound_tcp` (`metadata.type = "wireguard"`, SNI/`Host` sniffing);
  inner UDP routes per-flow through `dial_udp` keyed on
  `(peer, inner src, inner dst)` with `udp-timeout` eviction and `mtu - 64`
  reply caps. `udp`, `udp-timeout` and `max-connections` follow the TUN
  inbound's semantics. Behind the `listener-wireguard` feature; included
  in `full`, excluded from `minimal`.

- `dns.fake-ip-filter` recognizes the mihomo `+.*` wildcard suffix across
  all domain depths in both blacklist and whitelist modes.

- `dns.fake-ip-range6` installs an additional IPv6 fake-IP pool alongside the
  existing IPv4 pool. Each family preserves its mappings on unchanged reloads.
  Global-scope TUN routing (`auto-route: true` with `inet6-address`) captures
  that pool too — on Linux also for forwarded LAN/container traffic — and
  reloads update both families' routes.

- **hysteria2:** mihomo's `initial-stream-receive-window`, `max-stream-receive-window`,
  `initial-connection-receive-window` and `max-connection-receive-window` are honoured
  (they used to fail the node). Unset, the connection window ceiling is MemTotal/16
  (4-24 MiB), so a slow reader cannot park ~24 MiB per connection on a small router;
  4 GB+ hosts keep the stock windows.
- **mimalloc allocator on musl targets + `alloc-mimalloc` cargo feature** —
  Linux/Android musl builds now swap the global allocator to mimalloc
  unconditionally, fixing the stock allocator's freed-page retention that
  ratcheted RSS upward under periodic churn (url-test sweeps, provider
  rebuilds — observed 305 MB over 20 h on an embedded gateway). Other
  Linux/Android builds can opt in via `--features alloc-mimalloc`. Uses
  the mimalloc v2 line and no `override`, so C dependencies (e.g.
  BoringSSL) still use the platform malloc; `dhat-heap` takes precedence
  when both are enabled. Implements the `alloc-mimalloc` feature named
  by ADR-0008 §2 — the default-on question for other targets stays open
  for M2.
- `dns.proxy-server-nameserver-policy` selects nameservers for node domains
  without changing ordinary DNS. It preserves policy order on reload and uses
  the existing `nameserver-policy-exclusive` flag. Node-policy dependencies
  must bootstrap independently; see `docs/specs/proxy-server-dns-policy.md`.
- `dns.listen` now binds TCP and UDP at the same address. TCP connections use
  bounded admission, framed queries, per-query resolver reload and owned cleanup.
- **`dns` upstream through a proxy:** literal-address UDP upstreams dial the
  adapter's real datagram transport (`support_udp`) instead of always
  tunneling TCP — Shadowsocks-style UDP relays get native latency. TCP-only
  adapters, hostname upstreams and explicit `tcp://` entries keep the
  TCP-over-proxy path; a valid truncated UDP answer retries over the same
  proxy's TCP under the query's original deadline (ADR-0012).

- `redir-port` / `listeners: type: redir`: mihomo's REDIRECT inbound, rules
  owned by the deployer. `listeners: type: tproxy` takes `transparent: true`
  for TCP by real TPROXY (`IP_TRANSPARENT`, Linux, needs `firewall: false`).
- `routing-mark` (Linux only) sets `SO_MARK` on every outbound socket meow
  opens (proxy
  servers, DIRECT TCP/UDP, DNS, health checks, provider fetches), as mihomo;
  `PUT /configs` applies a new mark, and refuses one while meow's managed
  tproxy rules exempt the current mark. `GET /configs` reports the live mark.
  Not marked: inbound/reply sockets and SIP003 plugin subprocesses.
- **`dns.nftset`** (Linux): each A/AAAA answer whose domain and address the
  rules would route anywhere but `DIRECT` is added to an nftables set
  (`family#table#set`, dnsmasq `nftset=` style) before the answer leaves
  meow, so a firewall can intercept only those destinations and leave the
  rest to kernel forwarding / flowtable / hardware offload. Libc-only
  netlink writer; fake-IP answers skipped. See `docs/nftset.md`.
- **`lwip-libc-malloc`** feature (meow-app, meow-listener; meow-lwip
  `libc-malloc`): lwIP's pools and heap come from libc malloc on demand
  (`MEM_LIBC_MALLOC` compiles out `mem.c`'s heap arm including `ram_heap`;
  `MEMP_MEM_MALLOC` drops the static pool arrays) instead of ~3.2 MB of
  static `.bss` that `memp_init` touches when the TUN starts — 1.2–3 MB
  less anonymous RSS on a router, same throughput. Off in every bundle;
  silently inert without `listener-tun`.
- **mihomo dashboard parity** (#882): `GET /rules` reports mihomo's type
  names and the `extra` object (`disabled`, `hitCount`, `hitAt`);
  `PATCH /rules/disable` switches rules off, the switch following its rule
  across reloads; `GET/PUT/DELETE /storage/{key}` keeps dashboard settings
  (zashboard's sync); `POST /rules/append`. Rule lines in mihomo's API
  spelling (`DomainSuffix,a.com,DIRECT`) parse through `/rules`.
- Optional `dns.response-rules` select ordered, query-type-specific NODATA,
  REFUSED, static addresses with TTLs, forwarding or per-family fake-IP
  answers. Rules reuse domain/geosite/provider matching, honor hosts
  precedence and reload atomically with their resolver generation.

- **`support-x25519mlkem768: true`** — REALITY now offers an
  X25519MLKEM768 key share (its own X25519 key) ahead of X25519, which
  Xray REALITY servers >= 26.9.8 require; the REALITY ClientVer is a
  current Xray release, so servers with a `minClientVer` floor accept it.
- **`unified-delay: true`** — mihomo's global switch, re-applied on
  every config load and reported by `GET /configs`. A delay probe then
  sends two keep-alive `HEAD` requests on one connection and reports
  only the second: one round trip through the proxy instead of
  dial + proxy/TLS handshakes + request. A second request that fails
  in transport keeps the full first measurement, as upstream does.
- **`dns.nameserver-policy-exclusive: true`** — a `nameserver-policy`
  match then owns the query end-to-end: its nameservers answer, or the
  query fails, with no `fallback-filter` domain gate, no
  `ipcidr`/geoip rejection of its answers and no main/`fallback:`
  escalation — mihomo's `ipExchange` ordering, where a `matchPolicy`
  hit returns before every fallback check. `direct-nameserver`
  inherits the flag when `direct-nameserver-follow-policy` is on.
  Default `false` keeps the tiered behaviour.
- **`meow convert-ruleset <domain|ipcidr> mrs <source.mrs> [out.txt]`** —
  the `.mrs` → text direction of mihomo's `convert-ruleset`, e.g. for
  inspecting or hand-editing the `.mrs` rule-providers OpenWrt frontends
  ship. The text matches upstream's dump: a domain stored as both
  apex and subdomains collapses to one `+.domain` line, a suffix-only
  entry stays `.domain`, `ipcidr` ranges split into aligned CIDRs.
  Output goes through a unique `.pid.n.tmp` scratch renamed into place —
  never a truncated half-file, never a clobbered source behind a `..`
  path, a symlink, or a hard link — and decode failures name the file
  that failed. Keys that aren't valid UTF-8 are skipped with a count
  printed as a warning.
- **Scheduled `proxy-providers:` `health-check:` sweeps** — a provider
  with `enable: true` and a `url` now probes its members every
  `interval` (seconds, `0`→`300`; `timeout` in ms, `0`→`5000`), the same
  sweep `GET /providers/proxies/{name}/healthcheck` runs on demand. The
  first probe lands when the payload does — a commit between ticks wakes
  the loop like upstream's `setProxies` → `hc.check()` instead of
  waiting out the interval. An absent/empty `url` means no probes at all
  (upstream zeroes the interval there), and upstream's `lazy` —
  skipping sweeps while the provider is idle — is **not** honoured: meow
  tracks no per-provider last-touch, so an explicit `lazy: true` warns
  at load (same precedent as group `lazy`, #555). `expected-status`
  validates at load whenever the block is present, and a block with
  `enable` absent or `false` still feeds the manual endpoint and the
  `testUrl`/`expectedStatus` API echo.
- **`SAFE_PATHS` / `SKIP_SAFE_PATH_CHECK` environment variables** —
  mihomo's escape hatches around the provider path-containment guard.
  `SAFE_PATHS` is a `PATH`-style list of extra roots provider `path:`
  values may live under besides the provider cache directory (entries
  are trimmed, relative ones ignored); `SKIP_SAFE_PATH_CHECK` parses
  like Go's `strconv.ParseBool` and, when truthy, downgrades a
  containment failure to a loud `warn!` instead of rejecting the path.
- **`RULE-SET` inside `AND`/`OR`/`NOT` logic rules** —
  `AND,((NETWORK,udp),(RULE-SET,cn)),ProxyUDP` now resolves the provider
  reference inside the group, as mihomo does — the same provider map the
  top-level `RULE-SET` arm already used, plus the `src`-on-domain warn
  the top level had. In a rule-provider's own payload `RULE-SET` is
  still rejected eagerly — stricter than upstream, which resolves the
  name lazily at match time and tolerates cycles.
- **`tun.stack: system`** — on Linux the TUN's TCP is terminated by the
  host kernel instead of lwIP: the packet pump rewrites each connection
  to a kernel listener on the device address (an in-device NAT, as
  mihomo's `system` stack does), translating TSO/GRO aggregates whole, so
  a DIRECT relay splices and TCP throughput per CPU multiplies. UDP is
  parsed and built in the pump rather than by a userspace stack;
  UDP fragments, IPv6 extension headers and ICMP stay on lwIP
  (fragmented TCP is dropped). `mixed` maps to `system` with a warning
  (its UDP is not gVisor's here); `gvisor`, `mips` and non-Linux
  `system` fall back to `lwip` with a warning.
- **`sniff.QUIC` on TUN UDP flows** — the `sniffer:` block's `QUIC`
  protocol key now names a TUN UDP flow from the SNI inside the
  client's Initial packets (QUIC v1 and v2; draft-29 is not read),
  applying `skip-domain`/`force-domain`/`override-destination` the same
  way a TCP sniff does. Initials derive their keys from the client
  DCID alone (RFC 9001 §5.2), so the packet opens on-path: a UDP flow
  to a `QUIC` port holds back its first datagrams — at most
  `sniffer.timeout` and four packets, a tighter budget than upstream's
  ~3-second unbounded hold — until an Initial yields the name, then
  dials and forwards them upstream first. TCP flows on the same
  listeners keep the existing TLS/HTTP sniff; non-TUN inbounds carry
  no sniffed UDP.
- **`dialer-proxy` on `hysteria2` and `trusttunnel` (`quic: true`)
  nodes** — the QUIC endpoint's whole transport rides the front hop's
  UDP association, the WireGuard `with_dialer` contract (issue #899
  follow-up); TrustTunnel `quic: false` keeps its existing TCP path. A
  hysteria2 node's `ports`/`hop-interval` hopping is ignored with a
  warning beside a chain — a bound front association has no second port
  to hop to. `direct` and `ss` with an external SIP003 plugin still
  cannot take an injected dialer (relay-based wrapper fallback).

- **`dialer-proxy` on `anytls` nodes** — the vendored client accepts a
  per-instance transport dialer, so the session's TCP transport rides the
  injected front hop while TLS, auth, and stream framing stay on the
  client's own `TlsConnect` path (identical SNI/ALPN/verify profile to
  direct dials). Chained sessions pool, reuse, and reset exactly like
  direct ones; `udp: true` UoT rides the same chained session, and a
  front that cannot dial fails closed rather than falling back to a
  direct connection. `connect_over` relay sessions remain unpooled.

- **Unknown config keys warn at load** — every config section that used
  to drop keys its schema doesn't model (the top level, `dns:`, `tun:`,
  `sniffer:`, `geodata:`/`geox-url:`, `logbook:`, `traffic-ledger:`,
  `listeners:`, `proxy-groups:`, provider definitions and
  `subscriptions:`, plus per-`type` `proxies:` node inventories) now
  emits a sorted warn per rebuild: unrecognized keys aggregate with
  spelling hints, mihomo keys this build doesn't implement name the
  feature, and misplaced keys name the surface that honors them.
  Warn-only — a verbatim mihomo config keeps loading, `strict: true`
  does not promote them, and unknown keys round-trip through the config
  save path. (ADR-0002 Class B, issue #974)

### Changed

- Large classical rule-providers index consecutive exact and suffix domain rules
  for routing and DNS policy lookups. Mixed rules keep their original order.

- **WireGuard received packets are now serviced in the same pump pass
  that polls them**, removing a half-poll scheduling gap that left an
  inbound packet waiting for the next timer wakeup — this was the ~12.7 ms
  floor under every chained-WireGuard RTT. A pass that did work reschedules
  at once instead of the idle 10 ms sleep, smoltcp's TCP ACK delay drops
  from 10 ms to 1 ms, UDP socket queues grow 64→256 packets, the wire
  drain budget grows 64→256, and macOS `sendmsg_x`/`recvmsg_x` calls are
  chunked at 100 (XNU clips larger counts). On a LAN rig the chained
  WireGuard UDP echo RTT went from a 12.7 ms p50 to 0.35 ms and new-TCP
  churn from ~24 to ~850 connections/s.

- **Chained Hysteria2/TrustTunnel-H3 datagrams drop instead of stalling
  the whole QUIC engine when the front hop is congested.** The
  `ProxyPacketConn → SocketIo` bridge used `PollSender::poll_reserve`, so
  one full mpsc queue suspended the connection driver's entire poll —
  every stream on the association stalled behind a single slow front
  hop. `poll_send` now uses `try_send` (quic-go's semantics: QUIC's own
  loss recovery absorbs a dropped datagram, a stalled driver cannot be
  recovered), with a `dropped_tx` counter for observability. The
  outbound queue stays shallow at 512 (a deeper tail-drop FIFO would
  delay the loss signal and inflate quiche's RTT/BDP estimate) while
  the inbound queue grows 256→4096, UDP receive buffers grow to 7 MiB,
  the front hop gets a 1280 MTU hint, and the receive batch grows
  32→128. `quiche` and `shadowsocks` are now compiled at `opt-level=3`.

- **BoringTLS client connections resume sessions from a per-`SSL_CTX`
  ticket store.** Each connector keeps a 64-entry FIFO of
  `SslSession`s keyed by SNI, offers the newest via `SSL_set_session`
  only within the same context, and drops an SNI's whole queue when a
  handshake that offered a ticket fails (peer restart or ticket-key
  rotation makes stale tickets actively harmful). A node configured
  with `cert-pin` or `verify-name` never offers a cached ticket — a
  resumed handshake carries no Certificate for the override check to
  inspect. Verified live: `session_reused=true` on the
  `boring TLS handshake complete` debug line against sing-box. A
  `vless connect breakdown` debug line now reports per-phase connect
  timings (`tcp_ms`/`tls_ms`/`vless_ms`) for VLESS dials, plus first
  payload-write/first-server-data markers on Vision streams.

- **gRPC and XHTTP (stream-one) tunnels share one HTTP/2 connection per
  proxy**, as mihomo and Xray clients do, instead of a TCP + TLS/REALITY
  handshake per tunnel (each REALITY handshake costs the server a `dest`
  round trip). Only user dials straight to the server share it: a
  `dialer-proxy` chain, a relay hop and internal probes keep their own
  connection. A connection at the peer's concurrent-stream limit is passed
  over at once; an idle one is PINGed after 30 s and retired after 30 min;
  a network change (`reset_sessions`) drops it, and a reload builds new
  adapters with none.

- **meow-rules public API:** `MrsError::WrongFormat` carries the
  expected magic (`'MRS!'` vs `'MRS\x01'`) instead of being a unit
  variant, and `UpstreamRuleSetReader::for_each_domain` returns
  `Result<usize>` — the number of non-UTF-8 keys skipped during the
  walk. meow-common gains `sweep_scratch_siblings_excluding`, a
  keep-file variant of the stale-scratch sweep.
- **A `proxy-providers:` `health-check:` block whose `enable:` is absent
  or not `true` now logs a `warn!` naming the provider.** mihomo's
  `Enable` has no schema default, so a bare block runs no periodic
  sweep — but the block is no longer dropped: its `url`/`timeout`/
  `expected-status` still drive `GET /providers/proxies/{name}/
  healthcheck` and the `testUrl`/`expectedStatus` API echo, as upstream's
  unconditionally built `HealthCheck` does. An `enable: true` block with
  no `url` warns too (no probes upstream either).
- **Hysteria 2 sends far fewer ACK-only packets on downloads.** The
  connection driver flushed after every receive wakeup, answering a
  network-paced stream with one small ACK-only datagram per 2-3
  received packets — in a local profile that was ~70% of the driver's
  busy time. Flushes that would carry only an ACK are now held until
  eight datagrams have been accepted or the first unacknowledged one is
  200 µs old — a dedicated timer enforces the deadline, and any wakeup
  carrying commands, quiche timeouts, or freshly queued stream frames
  still flushes at once — and never while an application command
  arrived within the last millisecond, so an ACK can still ride on
  upstream data. Wakeups that delivered no payload — the bare-ACK
  traffic an upload receives — neither start nor keep a hold alive:
  one arriving mid-hold ends it rather than waiting out the deadline
  (read-progress wakeups still may), so an upload's own stream data
  never waits on it.

### Fixed

- On Unix, saved configurations, backups, downloaded proxy-provider caches,
  and subscription usage files use owner-only permissions. Saves preserve
  stricter owner permissions and replace each file atomically. (#978)

- **AnyTLS streams no longer wait for SYNACK.** A new stream used to wait up
  to 30 s for the server's SYNACK before the caller could send its first
  byte, adding a round trip to every connection and stalling every stream to
  a protocol v1 server (which never sends SYNACK). The stream is now returned
  right after the destination address, as in anytls-go, sing-anytls and
  mihomo. An error SYNACK still ends the stream, and the 3 s session watchdog
  still closes a session whose peer never answers.
- **WireGuard bridge latency.** Flush ready outgoing datagrams without a fixed
  delay and continue batching datagrams that are already queued.
- **DoH speaks HTTP/2.** DoH over TLS offered only the `http/1.1` ALPN, so
  a server that answers only over HTTP/2 failed every query with
  `doh: EOF inside response headers` (Yandex DNS, 77.88.8.8, accepts
  `http/1.1` and then closes each request unanswered). The client now offers
  `h2` and `http/1.1`, as mihomo does, and speaks whichever the server picks.
  On h2 an upstream keeps one shared connection and runs concurrent queries
  as streams on it; servers that pick HTTP/1.1 keep the keep-alive pool.
  HTTP/2 is behind the new app feature `dns-doh-h2` (meow-dns `doh-h2`), in
  `full` and out of `minimal`, where it would be the first user of the `h2`
  crate (ADR-0007); a `minimal` build keeps HTTP/1.1-only DoH.
- **Concurrent DNS-over-HTTPS startup.** Cold queries share the first TLS
  handshake and open HTTP/2 streams as soon as the connection is ready.
  HTTP/1.1 queries dial in parallel once the server selects that protocol.
- **`ech-opts` on a VLESS REALITY node.** A node with both was refused with
  `reality-opts cannot be combined with ech-opts` once the ECH config was
  known, whether inline or fetched from DNS. `ech-opts` is now ignored with a
  warning and no DNS lookup is made, as in mihomo, which takes the REALITY
  path before it looks at ECH. A malformed `ech-opts.config` is still
  refused.
- `DOMAIN-REGEX` payloads preserve commas, including repetition bounds such
  as `{1,3}`: classical rule providers take the whole tail after the first
  comma, while `rules:` entries and logic sub-rules take the last comma
  field as the target — matching upstream comma protection.
- `dns.proxy-server-nameserver-policy` now also rejects a proxy tagged while
  it carries a `dialer-proxy:` chain through the relay-based fallback
  wrapper (anytls and `direct` nodes — and `ss` with an external SIP003
  plugin — cannot take an injected dialer): the declared dependency is
  read through a `ProxyAdapter` query instead of a concrete-type downcast,
  so a front group parked on REJECT can no longer make the chain invisible.
- hysteria2 `max-stream-receive-window` values configured above
  `max-connection-receive-window` are clamped to the connection ceiling —
  a stream can never outrun connection credit — keeping the advertised
  `conn ≥ stream` invariant the code documents.
- Hostname TCP dialing tries the alternate address family after 250 ms so a
  stalled IPv6 or IPv4 connect does not starve a reachable alternative.
- Restore OpenHarmony builds of `meow-common` by matching the peer-aware
  outbound-interface helper's re-export to its platform availability.

- TUN UDP connection refresh now cancels pending QUIC sniffing, DNS resolution,
  route selection and outbound dialing, without waiting for establishment to
  finish on an obsolete network binding.

- Encrypted DNS `?proxy=NAME` parameters decode percent-escaped UTF-8 names,
  including spaces and URL delimiters, without changing SNI or the DoH path.
  Encode literal percent signs as `%25`; malformed escapes and control characters
  are rejected. Plain DNS `#PROXY` fragments and literal `+` stay unchanged.

- **`DOMAIN` payload check now consults `is_valid_host` itself** (the gate
  every `host`/`sniff_host` producer passes), so all-numeric non-IP
  spellings — libc `inet_aton` forms like `DOMAIN,2130706433`,
  `DOMAIN,123.456`, `DOMAIN,0177.0.0.1` — are flagged dead as hosts no
  listener can produce, while `DOMAIN,10.0.0.1` (`sniff_host` can still
  carry the literal) and `DOMAIN,0x7f000001` (a letter-bearing name a
  client may send) stay live. `DOMAIN-SUFFIX` keeps the label-structure
  check: an all-numeric
  payload can still end a legal mixed host (`x.2130706433`), closing the
  last #869 dead-key item.

- TUN UDP shutdown also cancels in-flight DNS hijack queries and owns the
  lwIP reply pump, so pending queries do not retain the stopped loop's replies.
  Completed flows leave the table without waiting for more packets; old task
  completions cannot remove a newer flow using the same address pair.

- **`rules:` payload-defect check closes the #869 gaps**: empty
  `DOMAIN-KEYWORD`/`DOMAIN`/`DOMAIN-SUFFIX`/`DOMAIN-REGEX` payloads are
  no longer silently classified — the KEYWORD needle is a total
  match-all (`contains("")` is true for every flow), an empty
  `DOMAIN,,X` or `DOMAIN-SUFFIX,,X` still matches every host-less
  IP-literal destination, and `Regex::new("")` is a zero-width match on
  everything, so each gets its own warning instead of the
  "can never match" label or silence; impossible-byte payloads
  (`*`, `+`, `?`, space, non-ASCII — outside the `is_valid_host`
  alphabet) are flagged dead on `DOMAIN`, `DOMAIN-SUFFIX`,
  `DOMAIN-WILDCARD` and `DOMAIN-KEYWORD` alike; and `sub-rules:` bodies
  plus `AND`/`OR`/`NOT` legs get the same pass `rules:` lines do.
  Lenient mode warns and keeps the rule — the empty needle still
  matches all, as mihomo does — while `strict: true` fails the load.
- **Plain-HTTP absolute-form requests with a duplicated `Host` header
  are refused with 400**, matching the origin-form path and `sniff_http`
  — RFC 9110 §5.4 permits refusing the ambiguous pair, which previously
  was forwarded to the origin verbatim (issue #869).
- TUN UDP loops own their flow tasks, cancelling blocked flows on shutdown
  or loop cancellation instead of retaining them until their idle timeout.

- TUN UDP flows join their reply reader before closing the packet connection;
  cancelling a flow also cancels its reader instead of leaving it detached.

- **A live fake-IP allocation wins routing over a conflicting sniffed
  name.** When the fake-IP pool maps the flow's destination to a domain
  (#908), a sniffed SNI/Host that differs no longer selects another
  domain's routing rule — the mapped name routes and dials the flow.
  The same conflict is cleared when the allocation is stale and the
  listener-supplied `host` survives; an equal sniffed name (modulo its
  FQDN trailing-dot spelling) is kept for the API's `sniffHost` field.
- **The tproxy/redir listener drops unsafe original destinations.** A
  REDIRECT'd or TPROXY'd TCP flow whose recovered destination is port 0,
  unspecified, loopback, multicast or broadcast is refused before routing,
  as is a same-port flow aimed at one of the host's own interface
  addresses — the only genuine self-target on a wildcard bind, which
  previously refused every same-port destination. IPv4-mapped IPv6
  destinations are canonicalised before the checks.
- Internal HTTP fetch errors omit full request/redirect URLs and response
  body snippets from provider diagnostics, preserving the HTTP status and
  failure category without copying subscription credentials into logs.
- **Provider download memory.** Buffer each response body once and limit
  each rule-provider prefetch worker to four concurrent downloads.

- **Hysteria 2 UDP relay no longer collapses under load.** A full
  driver queue reported `Closed`, so the tunnel tore the association
  down and re-dialled per datagram — a fresh server-side socket and
  source port mid-flow that connected UDP peers (iperf3, QUIC, games)
  then ignore. Congestion, oversized payloads and malformed fragment
  sets are now dropped as a UDP link would, counted and logged at
  powers of two. The QUIC layer also runs BBRv2 — quiche's default
  CUBIC shrank its window on datagram loss — and probes the path MTU
  at a 1452-byte send cap, matching quic-go, instead of splitting
  large datagrams across two 1200-byte packets. The congestion
  control is connection-level, so TCP upload through the node moves
  off CUBIC with it; and a node that sets `up:` now warns at load
  that the field is ignored — quiche has no Brutal, the upload
  congestion control a bandwidth hint would select.
- VLESS `xhttp-opts.mode: auto` resolves like Xray's client —
  `stream-one` under REALITY without `download-settings` — so nodes
  carrying it (3x-ui subscriptions ship it verbatim) load instead of
  being dropped; resolutions to the unimplemented `stream-up` /
  `packet-up` are refused naming the resolved mode, and an empty
  `mode: ''` counts as `auto`.
- A DNS upstream named by an IPv6 or IPv4-mapped address is now dialed
  from a socket of the peer's address family: a native `2001:db8::53`
  nameserver previously got an IPv4-bound UDP socket and failed at
  `connect()`, and a `[::ffff:8.8.8.8]` entry is canonicalised to plain
  IPv4 for `udp://`, `tcp://`, `tls://` and `https://` alike, including
  `?proxy=` forwards. A custom `SocketFactory` whose `bind_udp` returns
  a single-family socket must now override `bind_udp_for_peer`; the
  default `bind_udp_for_peer` method rejects a family-mismatched
  pairing with `AddrNotAvailable` up front.
- `tun.inet4-address` accepts mihomo's list form (`[198.18.0.1/30]`, the
  only form mihomo itself accepts) — the first entry is used, with a
  warning when there are more — in the config and in `PATCH /configs`.
- API: request bodies decode as JSON whatever their `Content-Type`, as
  mihomo does — dashboards that PUT a selection as `text/plain` or untyped
  no longer get 415.
- **Controller browser access.** Without a secret, use an IP address or
  `localhost` and access the REST API and WebSocket endpoints from the
  controller's origin. With a secret, cross-origin dashboard preflights
  explicitly allow the `Authorization` header when requested.

- **UDP flows on the tproxy, TUN and Shadowsocks inbounds now stop on
  termination signals even while an upstream write is pending** (extends
  #893): `write_packet` races the idle timeout, outbound-session flush and
  reply-reader exit everywhere it is awaited, so a stalled upstream can no
  longer pin a flow. A full TUN reply queue drops the reply with a debug
  log instead of parking the flow, and a short upstream write retires the
  flow without a partial retry on every path.

- **Dial errors name the node behind a group.** A failed dial through a
  proxy group logged only the rule's target (`dial error: …`), which hides
  which member failed. The line now reads `dial error using Proxy → HK-01:
  …`, naming the member the dial itself went through (a concurrent dial
  moving a round-robin group on does not change it); a leaf target is
  named once.
- **Plain-HTTP origin-form requests work again.** `GET /path` + a `Host:`
  header — the request shape every browser sends a plain-HTTP proxy —
  was refused with 400 by the #734 hostname gate, which only looked at
  the request target's (empty) authority. The listener now takes the
  authority from the `Host:` header for `/`-leading request targets and
  runs it through the same gate: `Host: example.com` routes by rules, an
  IP literal folds into `dst_ip`, an explicit `:port` is honoured (a `:0`
  port names no socket and is refused), and a non-hostname or duplicated
  `Host` value is refused with 400 like any bad authority.
- **A sniffed name no longer outvotes an explicit destination.** With
  `sniffer.enable: true` and `override-destination: false`, a request
  like `GET http://evil.com/` carrying `Host: good.example` landed the
  sniffed name in `sniff_host`: DOMAIN rules matched `good.example` and
  let the flow fall to `MATCH`, while the dial still went to `evil.com` —
  a `DOMAIN,evil.com,REJECT` rule was bypassed. A sniffed name is now
  adopted only when the destination carries no routing name of its own —
  an empty host or an IP literal; an explicit domain authority (CONNECT
  target, absolute-form URI, SOCKS5 domain) always wins. Two opt-ins
  override the priority: `override-destination: true` rewrites the
  destination with the sniffed name, keeping rules and dial consistent,
  and a `force-domain` entry matching the destination adopts the sniffed
  name into `sniff_host` anyway — the CDN-front contract, routing by the
  name on the wire while dialing the authority.
- **All-digit address spellings no longer pass `is_valid_host`.** A name
  made only of digits and dots (`2130706433`, `0177.0.0.1`, `123.456`)
  is an `inet_aton` address form a libc dial path would fold into an IP —
  not a hostname the DOMAIN rules checked. Go's `isDomainName` parity: at
  least one byte must be non-numeric (`-`/`_` count, so `123-456` still
  passes). Letter-bearing `inet_aton` spellings (`0x7f000001`,
  `0x7f.0.0.1`) still pass, as under Go — a known residual on dial paths
  that never touch the injected resolver: a user-built `type: direct`
  node with no `dns:` section still folds them through libc.
- **A trailing-dot destination now hits its DOMAIN rules.** A client
  naming `evil.com.` — the fully-qualified spelling — used to slip past
  `DOMAIN,evil.com,REJECT` because rule matching compared the host
  verbatim. `Metadata::rule_host()` now strips trailing dots on both the
  `host` and `sniff_host` paths, on the origin-form `Host:`, CONNECT, and
  absolute-form targets alike; the stored `host` keeps its verbatim form,
  so dialing and upstream CONNECT lines are unchanged.
- **Dead domain entries in static config are surfaced.** An empty-label
  key (`a..b`, `..x`) builds a `DomainTrie` node no query can reach, a
  `DOMAIN`/`DOMAIN-SUFFIX` rule payload with an empty label, a leading or
  trailing dot (`.x.com`, `x.com.`), or a `*`/`+` byte (`DOMAIN,*.x.com`
  compares verbatim and can never equal a host) can never match the
  normalized rule host it is compared against, a `DOMAIN-WILDCARD`
  payload with a literal `+` (its matcher globs `*` only, so `+.x.com`
  is dead there too) or a dead literal label (`*.foo.`, `a..b`) anchors
  a match no host satisfies, and a `DOMAIN-KEYWORD` needle containing
  `..` names a substring no host holds — while an all-dots or
  prefix-only key (`"."`, `"+."`) is refused by the trie outright.
  `hosts:`, `nameserver-policy`, `fallback-filter.domain`,
  `fake-ip-filter`, sniffer `skip-domain`/`force-domain`, and `rules:`
  domain payloads now warn naming the entry in lenient mode and hard
  error in strict mode; a flagged entry that still loads matches
  exactly as before — the check changes the load outcome (lenient
  warning vs strict refusal), not what the entry matches.
  `DOMAIN-REGEX` stays unchecked: whether an arbitrary pattern can match
  a normalized host is not decidable by label inspection.
- **Controller secret changes require a restart.** `PUT /configs` rejects
  adding, changing, or removing the YAML secret, even with `?force=true`.
  Reloads that preserve the YAML secret work with a startup override.

- **UDP to a loopback destination works under TUN global route scope.**
  With `tun.auto-route: true` (or `global`) meow binds its own sockets to
  the physical interface against routing loops, and decided that for UDP
  by the socket's wildcard *local* address — so every UDP socket was
  bound, and DIRECT UDP to `127.0.0.1` / `::1` (or a name resolving to
  one) failed (`WSAEADDRNOTAVAIL` on Windows), as did UDP to a proxy
  server or chained hop on loopback (Shadowsocks, SOCKS5, Hysteria2,
  TrustTunnel QUIC, kcptun, dialer-proxy). The binding is now decided by
  the destination: loopback peers are left unbound on Linux, macOS and
  Windows (Linux bound loopback TCP too), everything else — LAN,
  link-local and multicast included — keeps it. IPv4-mapped destinations
  get an IPv4 socket; native IPv6 keeps its scope id.
- Update the workspace's locked `rustix` dependency to `1.1.6` to address
  [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486.html) (#973).
- **A UDP flow matched to a `dialer-proxy`-chained target whose inner is
  non-transparent now fails loudly at the named rule** instead of sliding
  to a later rule that may resolve to `DIRECT` (issue #969): the chain
  the operator pinned cannot be silently replaced, and the dial refuses
  with `UdpNotSupported`. A chain over a transparent inner
  (`type: direct`) is unchanged — UDP routes through the front hop's
  association — and a plain `udp: false` node keeps mihomo's `continue`
  semantics, the scan sliding to the next rule as before.
- fix(tunnel): UDP flows to an injected `dialer-proxy` node whose inner
  cannot carry UDP (e.g. `type: http`, or `type: ss`/`type: socks5` via a
  UDP-incapable front) now fail closed at the matched rule instead of
  silently sliding to `DIRECT` — the injected-path counterpart of the
  #969 fix above, since an injected leaf carries no `DialerProxyAdapter`
  to report the configured chain; a new `ChainedProxy` registry marker
  reports it instead (#969). The same verdict now reaches the scan
  through a *group* target too: every group type forwards
  `is_dialer_proxy_non_transparent` to the member its `support_udp`
  picks (the selector's selection, the url-test/fallback pick, the
  relay's UDP exit hop, the load-balance live member set), so a matched
  rule targeting a group whose pick is a chained UDP-incapable member
  stops the same way instead of rerouting the flow past the pinned
  chain. Provider-sourced nodes whose `dialer-proxy` was injected are
  marked `ChainedProxy` exactly like static `proxies:` entries, closing
  the last spot a chained leaf could answer `false` (#969).

- **`vless` `flow: xtls-rprx-vision` UDP no longer sends a bare
  `Cmd::Udp` request** — strict servers (sing-box ≥1.12's vendored
  sing-vmess `vless.Service`) validate `request.Flow == account.Flow` on
  every command, so the empty-addon datagram request was rejected with
  `flow mismatch` and UDP timed out while TCP worked. Vision UDP now
  rides a per-association Mux.Cool session — a `CommandMux` request
  carrying the `xtls-rprx-vision` addon with the datagrams as a
  `network=0x02` substream — the shape xray, mihomo and sing-box
  clients use. A domain `UdpTarget::Name` warns once and falls back to
  the bare request; without the `mux` feature a vision node reports
  `support_udp() = false`. Non-vision UDP is unchanged.

- **WireGuard UDP flows now recover after session expiry without waiting
  for TCP traffic.** `encapsulate`'s no-session arm deduped on
  `is_in_progress()`, so for the whole post-expiry retry generation —
  up to a `REKEY_ATTEMPT_TIME` window — a fresh datagram could only
  queue behind the in-flight `InitSent` and was silently dropped when
  the generation gave up; only smoltcp's retransmitted TCP SYNs stayed
  queue-resident long enough to flush on completion. Matching the
  kernel's `wg_packet_send_queued_handshake_initiation`, an in-flight
  initiation whose birthdate is older than `REKEY_TIMEOUT` is now
  re-armed by packet pressure — the same forced-resend call
  `update_timers` makes on a rekey timeout, throttled at the same 5 s
  floor.

- **OpenWrt controller credentials.** The service reads its secret from a
  root-only runtime file, and the LuCI API helper sends the bearer header
  through standard input. Managed UCI and YAML files use mode `0600`.

## [0.29.0] - 2026-11-05

### Added

- **Inbound zombie-connection reaping** (`tcp-keepalive*` +
  `tcp-idle-timeout`): every accepted TCP socket on the
  mixed/http/socks5/tproxy/shadowsocks inbounds now gets `SO_KEEPALIVE`
  plus configurable `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT`
  (`tcp-keepalive`, `tcp-keepalive-idle: 300`, `tcp-keepalive-interval: 30`,
  `tcp-keepalive-probes: 5` — ~450 s to detect a peer that leaves Wi-Fi
  without FIN/RST), and an opt-in `tcp-idle-timeout` (off by default —
  no behaviour change without the key) tears down established relays
  silent in **both** directions for that many seconds instead of letting
  them pin a `max-connections` permit forever — covering what keepalive
  cannot see (TUN netstack flows, dead-but-still-ACKing upstreams).
  `tcp-keepalive: false` performs no setsockopt; `tcp-idle-timeout: 0`
  (or absent) leaves the bound off. `PUT /configs` validates all five
  keys and applies the idle bound to relays started after the commit;
  the keepalive posture is a listener-startup snapshot.
- **Traffic ledger** ([ADR-0015](docs/adr/0015-traffic-ledger.md)): meow
  now keeps, for every local day, the bytes and connections per host
  (registrable domain), app, leaf policy and interface label, for 62 days
  in `<home>/traffic/traffic.db`, so a client can show today, this month
  and last month grouped any of the four ways. A node that carries
  another outbound's `dialer-proxy` hop counts that traffic in its policy
  row too, apart in `via_upload` / `via_download` / `via_requests`; the
  other views and the totals count each flow once. The app is the package
  name on Android and, on Linux, macOS and Windows, the owner of a flow
  from this host (a loopback client, or the host's own traffic through
  TUN or a transparent listener), looked up off the connection's path.
  `GET /traffic/ledger` serves it (`from`, `to`, `by`, and `host` /
  `app` / `policy` / `interface` to drill down); `DELETE /traffic/ledger`
  empties it. On by default: `traffic-ledger: {enable: false}` turns it
  off, and `hosts: false` / `apps: false` keep no hosts / apps (no
  lookups). In `full` builds, not `minimal`.
- **`dns.direct-nameserver`**: `DIRECT` outbounds now resolve their
  destination through `direct-nameserver` when it is set, as mihomo does,
  instead of always using the main `nameserver` list. With
  `direct-nameserver-follow-policy: true` the `nameserver-policy` applies
  to those lookups too. A named destination is resolved through it even
  when rule matching already resolved it through the main nameservers.
  This covers UDP (QUIC included): a DIRECT UDP flow sends to the
  direct-resolved address, and one the main nameservers cannot resolve
  falls back to `direct-nameserver` instead of being dropped; a UDP flow
  whose name was only snooped back from its address (redir-host) keeps
  that address, as in mihomo. User-declared
  `type: direct` proxies follow it too unless they set their own `dns:`.
  Configs without `direct-nameserver` behave as before.
- **AnyTLS TLS options**: support certificate SHA-256 `fingerprint` pinning,
  `name-cert-verify`, `alpn`, and existing `client-fingerprint` profiles for
  direct and relay connections. Explicit verification remains mandatory
  with `skip-cert-verify`; malformed pins fail configuration validation.
- **Static 32-bit ARM musl release target** — releases and alpha
  prereleases now ship `meow-<ref>-armv7-unknown-linux-musleabihf.tar.gz`,
  a statically linked musl binary for 32-bit ARM routers. The existing
  `armv7-unknown-linux-gnueabihf` build is dynamically linked and needs
  `GLIBC_2.28`, which Alpine's armhf `gcompat` does not provide, so
  `execve` fails with `ENOENT` on a file that exists. The target builds in a
  musl cross toolchain container (`scripts/build-armv7-musl.sh`) instead of
  via `cargo zigbuild`: musl 1.2.x headers declare `time_t` as 64-bit on
  32-bit targets (time64/Y2038 hardening) while Rust's `libc` crate types it
  as `i32`, so bindgen emits a 64-bit `X509_VERIFY_PARAM_set_time` and
  `boring` fails to compile; a real cross toolchain plus a one-line cast in
  `boring` gets past both.

### Changed

- **The routing log names the node a group dials through.** The
  per-connection `match` line used to name only the rule's adapter, so a
  flow through a group read `using my-ss`. It now adds the member in
  brackets, as mihomo prints its chain: `using my-ss[HK-01]`. Nested
  groups print the outer group and the final member (`Proxy[HK-01]`). A
  plain proxy, DIRECT and REJECT print as before. The member is the one
  the dial will take, the same one `/connections` lists in `chains`; a
  relay group prints as itself (#895).
- **Memory reporting on Linux reads `/proc/self/status`**: `meow-api`
  takes `VmRSS` from procfs on Linux and no longer links `sysinfo` there;
  other platforms keep `sysinfo` with its default features off, which
  drops rayon too. The reported number is the same kernel counter. Default
  musl binaries shrink by about 73 KB on x86_64 and 60 KB on aarch64
  (#835).

### Fixed

- SOCKS5 UDP sessions now stop on outbound flush or reply-reader failure even
  while a packet write is pending. A short write retires the session without
  retrying any part of the datagram.

- **PROCESS-NAME, PROCESS-PATH and UID rules match every IPv4 client of
  a dual-stack listener** (`bind-address: "::"`). The process lookup ran
  on the client's IPv4-mapped address, so it missed clients with an
  AF_INET socket, the usual kind (curl, browsers). It now looks the IPv4
  address up, in the IPv4 socket table and then (Linux, Windows) the IPv6
  one, so it finds AF_INET clients and AF_INET6 ones on an IPv4 address
  (Java's default) alike.
- **`anytls` no longer silently ignores `ech-opts`** (#870): an enabled
  `ech-opts` or a `certificate`/`private-key` client certificate is now a
  config-load error, as for hysteria2, instead of connecting with the SNI in
  the clear. The other ignored mihomo fields (`shadow-tls-opts`,
  `restls-opts`, `jls-opts`, `client-metadata`, `idle-session-*`,
  `min-idle-session`, `disable-reuse`) now log one load-time warning.
- **Plain-HTTP origin-form requests work again.** `GET /path` + a `Host:`
  header — the request shape every browser sends a plain-HTTP proxy —
  was refused with 400 by the #734 hostname gate, which only looked at
  the request target's (empty) authority. The listener now takes the
  authority from the `Host:` header for `/`-leading request targets and
  runs it through the same gate: `Host: example.com` routes by rules, an
  IP literal folds into `dst_ip`, an explicit `:port` is honoured (a `:0`
  port names no socket and is refused), and a non-hostname or duplicated
  `Host` value is refused with 400 like any bad authority.
- **A sniffed name no longer outvotes an explicit destination.** With
  `sniffer.enable: true` and `override-destination: false`, a request
  like `GET http://evil.com/` carrying `Host: good.example` landed the
  sniffed name in `sniff_host`: DOMAIN rules matched `good.example` and
  let the flow fall to `MATCH`, while the dial still went to `evil.com` —
  a `DOMAIN,evil.com,REJECT` rule was bypassed. A sniffed name is now
  adopted only when the destination carries no routing name of its own —
  an empty host or an IP literal; an explicit domain authority (CONNECT
  target, absolute-form URI, SOCKS5 domain) always wins. Two opt-ins
  override the priority: `override-destination: true` rewrites the
  destination with the sniffed name, keeping rules and dial consistent,
  and a `force-domain` entry matching the destination adopts the sniffed
  name into `sniff_host` anyway — the CDN-front contract, routing by the
  name on the wire while dialing the authority.
- **All-digit address spellings no longer pass `is_valid_host`.** A name
  made only of digits and dots (`2130706433`, `0177.0.0.1`, `123.456`)
  is an `inet_aton` address form a libc dial path would fold into an IP —
  not a hostname the DOMAIN rules checked. Go's `isDomainName` parity: at
  least one byte must be non-numeric (`-`/`_` count, so `123-456` still
  passes). Letter-bearing `inet_aton` spellings (`0x7f000001`,
  `0x7f.0.0.1`) still pass, as under Go — a known residual on dial paths
  that never touch the injected resolver: a user-built `type: direct`
  node with no `dns:` section still folds them through libc.
- **A trailing-dot destination now hits its DOMAIN rules.** A client
  naming `evil.com.` — the fully-qualified spelling — used to slip past
  `DOMAIN,evil.com,REJECT` because rule matching compared the host
  verbatim. `Metadata::rule_host()` now strips trailing dots on both the
  `host` and `sniff_host` paths, on the origin-form `Host:`, CONNECT, and
  absolute-form targets alike; the stored `host` keeps its verbatim form,
  so dialing and upstream CONNECT lines are unchanged.
- **Dead domain entries in static config are surfaced.** An empty-label
  key (`a..b`, `..x`) builds a `DomainTrie` node no query can reach, a
  `DOMAIN`/`DOMAIN-SUFFIX` rule payload with an empty label, a leading or
  trailing dot (`.x.com`, `x.com.`), or a `*`/`+` byte (`DOMAIN,*.x.com`
  compares verbatim and can never equal a host) can never match the
  normalized rule host it is compared against, a `DOMAIN-WILDCARD`
  payload with a literal `+` (its matcher globs `*` only, so `+.x.com`
  is dead there too) or a dead literal label (`*.foo.`, `a..b`) anchors
  a match no host satisfies, and a `DOMAIN-KEYWORD` needle containing
  `..` names a substring no host holds — while an all-dots or
  prefix-only key (`"."`, `"+."`) is refused by the trie outright.
  `hosts:`, `nameserver-policy`, `fallback-filter.domain`,
  `fake-ip-filter`, sniffer `skip-domain`/`force-domain`, and `rules:`
  domain payloads now warn naming the entry in lenient mode and hard
  error in strict mode; a flagged entry that still loads matches
  exactly as before — the check changes the load outcome (lenient
  warning vs strict refusal), not what the entry matches.
  `DOMAIN-REGEX` stays unchecked: whether an arbitrary pattern can match
  a normalized host is not decidable by label inspection.
- **UDP to a loopback destination works under TUN global route scope.**
  With `tun.auto-route: true` (or `global`) meow binds its own sockets to
  the physical interface against routing loops, and decided that for UDP
  by the socket's wildcard *local* address — so every UDP socket was
  bound, and DIRECT UDP to `127.0.0.1` / `::1` (or a name resolving to
  one) failed (`WSAEADDRNOTAVAIL` on Windows), as did UDP to a proxy
  server or chained hop on loopback (Shadowsocks, SOCKS5, Hysteria2,
  TrustTunnel QUIC, kcptun, dialer-proxy). The binding is now decided by
  the destination: loopback peers are left unbound on Linux, macOS and
  Windows (Linux bound loopback TCP too), everything else — LAN,
  link-local and multicast included — keeps it. IPv4-mapped destinations
  get an IPv4 socket; native IPv6 keeps its scope id.

## [0.28.0] - 2026-10-30

### Changed

- **`v2ray-plugin`'s `mux` now defaults to on**, as in the upstream
  client (`-mux` defaults to 1) and mihomo; it used to default to off.
  A node without a `mux` key now speaks Mux.Cool, which a server on
  default options requires; set `mux: false` (or `mux=0` in SIP003
  `plugin-opts`) for a server started with `mux=0`. A number counts as
  on unless it is 0, as upstream reads it.
- **The `ss` outbound keeps only the plugins `minimal` always promised**:
  the four built-in SIP003 plugin transports — `restls`, `jls`,
  `shadow-tls` and `gost-plugin` — moved behind Cargo features of the
  same names (forwarded through `meow-config` and `meow-app`), narrowing
  `ss` itself to Shadowsocks plus `simple-obfs` and `v2ray-plugin`,
  matching the minimal rationale ADR-0007 §1 wrote down (SS +
  `v2ray-plugin` + Trojan; `simple-obfs` ships inside `ss` and is not
  named there). `full` and default builds
  still enable all four, so release binaries are unchanged; a `minimal`
  build measured 10,003,680 B on x86_64-musl, about 254 KiB smaller.
  On a build without a plugin, `plugin: <name>` on an ss node keeps the
  node bound as an unavailable placeholder — `meow -t`, boot,
  `PUT /configs` and provider refreshes all read it identically, and
  a `select` group, an explicit `MATCH` target or a `dialer-proxy`
  chain naming it fails the dial with `plugin '<name>' is not compiled
  into this build; rebuild with \`--features <name>\`` instead of the
  node silently dropping and letting that reference slide to a sibling
  or DIRECT (`fallback`/`url-test`/`load-balance` still skip the dead
  member by liveness). Because the reserved names still count as
  built-in, the node can never fall through to spawning an external
  SIP003 binary of the same name; the same guard closes that
  fallthrough for `kcptun` and `ech-tls-tunnel`, whose disabled builds
  previously could reach the external-plugin path. `gost-plugin`
  implies the `mux` Cargo feature, so its `mux: true` default always
  works.
- **DIRECT relays splice on Linux and Android**: when both ends of a
  relay direction are plain TCP sockets (a SOCKS5, HTTP CONNECT, mixed
  or TProxy client going DIRECT), the bytes now move socket to pipe to
  socket inside the kernel with `splice(2)` instead of through the relay
  buffer. The pipe replaces the 32 KiB buffer once a flow passes
  128 KiB, so short flows and relay setup are unchanged; a direction
  keeps the buffer copy when the pipe cannot be created or comes out
  smaller than the buffer, or when `SIGPIPE` is not ignored in the
  embedding process. Every proxy protocol and the TUN netstack keep the
  copy. In a LAN lab, CPU per GB fell from 1.04 s to 0.30 s on download
  and from 1.56 s to 0.70 s on upload. For embedders,
  `meow_tunnel::route_inbound_tcp` now requires a `'static` inbound
  stream type, and `ProxyConn` gained `tcp_stream()` (default `None`).
- **hysteria2 downloads run up to four times faster**: the QUIC driver
  drains up to 32 queued datagrams per wakeup and acknowledges them with
  one flush, where it used to take one datagram, flush and send an ACK
  for every packet. Its socket asks for a 7 MiB receive buffer, the size
  quic-go uses (forced with `SO_RCVBUFFORCE` when meow runs privileged
  on Linux, halved until accepted on macOS); the OS default of about
  208 KiB overflowed on long paths, about 30,000 dropped datagrams per
  300 MB at 170 ms. Against the official hysteria v2.13.0 server, an
  unshaped lab link went from 223 to 986 Mbps and a 170 ms / 300 Mbit
  path from 141 to 279 Mbps (mihomo: 1488 and 286 Mbps), at 9 s instead
  of 43 s of CPU per GB.
- **VLESS REALITY records run on BoringSSL**: REALITY's TLS 1.3 record
  layer sealed and opened records with RustCrypto's `aes-gcm` and
  `chacha20poly1305`, which no build ran with the ARMv8 AES instructions,
  and handed plaintext to the reader a byte at a time. Records are now
  opened in place with BoringSSL and a write seals up to four records in
  one frame. This covers REALITY without `flow`, and Vision connections
  that keep REALITY's records (a non-TLS inner stream, or a server that
  never switches to direct copy). Against Xray 26.3.27, a REALITY
  download went from 388 to 3271 Mbps and an upload from 783 to
  2755 Mbps. The `reality` feature no longer pulls in
  `chacha20poly1305`. No wire change.
- **shadow-tls v3 halves its CPU per GB**: the per-record HMAC-SHA1 runs
  on BoringSSL's SHA-1 instead of RustCrypto's (189 to 705 MB/s at the
  release profile's `opt-level = "z"`), and shadow-tls, restls and jls
  queue record bytes with a memcpy instead of a per-byte loop. Upload
  through a shadow-tls v3 server went from 828 Mbps at 9.85 s/GB to
  1683 Mbps at 4.23 s/GB. The `shadow-tls` feature no longer pulls in
  the `sha1` crate.
- **Dependencies' trace-level `log` records are no longer built**: the
  `log` facade's maximum level used to stay at TRACE whatever level meow
  ran at, so every `log::trace!` in a dependency (quiche writes one per
  QUIC packet) was formatted and then discarded. It is now DEBUG, or
  TRACE when the console filter enables TRACE (`RUST_LOG=trace`,
  `RUST_LOG=info,quiche=trace`), and follows log-level reloads.
- **The match log names the target of a rule without a payload**:
  `MATCH,DIRECT` now logs `match MATCH(DIRECT) using DIRECT` instead of
  `match MATCH() using DIRECT`, and a flow no rule matched logs
  `Final(DIRECT)`. Rules with a payload log as before, and
  `/connections` still reports `rule: "MATCH"` with an empty
  `rulePayload`.

### Fixed

- **The built-in `v2ray-plugin` client works with servers on default
  options**: an official v2ray-plugin server multiplexes with Mux.Cool
  unless it runs with `mux=0`, but meow parsed `mux` and then sent the
  Shadowsocks stream raw, so the server dropped every connection
  (`common/mux: invalid metalen`) and only `mux=0` servers worked. meow
  now frames the stream as Mux.Cool, one sub-connection per WebSocket
  connection, sending the same session target as the upstream client.
- **A Shadowsocks connection no longer loses the tail of a large first
  write**: the `shadowsocks` crate seals the request header and the first
  payload into a single chunk (16 KiB for AEAD, 64 KiB for AEAD-2022) and
  reports the whole payload sent, so any first write past that limit
  dropped its tail silently. With the `none` cipher it reported everything
  sent however little the transport took, which v2ray-plugin's 8 KiB
  Mux.Cool frames could hit. meow now caps the payload coalesced with the
  header at 8 KiB and, with `none`, sends the header on its own.
- **A `hosts:` key with a trailing dot takes effect**: a fully qualified
  key such as `example.com.` landed in a trie slot no query could reach,
  with no warning, since lookups trim the dot and inserts kept it.
  Inserts now strip trailing dots too, for exact, `*.` and `+.` keys; a
  key that is only dots is rejected.
- **HTTP/2 clients refuse server push**: the gRPC, h2, xhttp and
  sing-h2mux transports and TrustTunnel's HTTP/2 client left
  `SETTINGS_ENABLE_PUSH` at its default of 1 but never read pushed
  streams, so a peer could park them on the shared connection window.
  Every client now sends `ENABLE_PUSH = 0`.
- **OpenWrt: LAN DNS reaches dnsmasq with DNS hijacking off**: in tproxy
  mode with `dns_hijack='0'`, a LAN client's UDP query to the router
  entered meow's UDP TPROXY listener, whose reply could not bind the
  address dnsmasq holds (`Address in use (os error 98)`), so it was
  dropped. UDP/53 now always skips TPROXY: with hijacking on, the dstnat
  redirect still answers it; with hijacking off, it follows normal
  routing, so UDP DNS to public resolvers is no longer proxied either.
  TCP DNS is unchanged.

### Security

- **Destination hosts that are not hostnames are refused**: listeners
  copied client-supplied destination bytes into the connection's host
  unchecked, so a host such as `a@evil.com` missed
  `DOMAIN,evil.com,REJECT` while the upstream proxy, reading the HTTP
  `CONNECT` line or the h2 `:authority`, connected to `evil.com`. A host
  must now be an IP literal or a DNS hostname (ASCII letters, digits,
  `-` and `_`, labels of 1-63 bytes, at most 253 bytes, one optional
  trailing dot). HTTP CONNECT and absolute-form requests answer 400,
  SOCKS5 CONNECT replies `0x01`, SOCKS5 and Shadowsocks UDP drop the
  datagram, the Shadowsocks inbound closes the connection, and the TLS
  SNI and HTTP Host sniffers and DNS snooping ignore such a name. The
  tunnel also drops a flow whose fake IP maps back to such a name, and
  the HTTP and TrustTunnel outbounds refuse to send one. A raw non-ASCII
  name, such as UTF-8 `bücher.de` over SOCKS5, is refused rather than
  converted to punycode.

## [0.27.0] - 2026-10-28

### Added

- **`meow-cli`, a command-line controller for a running meow**: a second
  binary, shipped beside `meow` in the desktop release archives (Windows,
  macOS, Linux glibc and musl on x86_64 and aarch64), that drives the
  REST API from a shell or a script. It shows status, switches the mode,
  log level and TUN, lists groups and switches, pins or unpins their
  members, delay-tests groups and proxies, lists rules, lists, inspects and
  closes connections, queries and flushes DNS, updates providers and
  subscriptions, reads the logbook, follows the log and traffic, and
  reloads a config file. On the machine meow runs on, as the same user, it
  needs no options: once its `external-controller` is up, meow writes the
  address and the API secret to a file only that user can read, and
  removes it on exit, so meow-cli also finds a meow that a desktop GUI
  started with the secret on its command line. `--controller` and
  `--config` name another address, and that meow's file still supplies the
  secret when it bound exactly that address; `MEOW_SECRET` and
  `--secret-stdin` override it. There is no secret flag, so the secret
  never lands in shell history. A meow running as root
  publishes in `/var/run/meow`, for root; the systemd unit `meow install`
  writes now creates that directory (`RuntimeDirectory=meow`).
  `--json` prints the API's answers for scripts. The same archives carry
  an agent skill in `skills/meow-cli/`, in the Agent Skills format, that
  teaches a coding agent to use it, including which commands change state;
  `meow-cli skill` prints its `SKILL.md`. The crate is not published on crates.io,
  where the name belongs to an unrelated crate.
- **Chain health checks for `dialer-proxy` chains**: `meow-cli chain-health
  <proxy> <dialer>` and `GET /proxies/{name}/chain-health?dialer=…` dial a
  proxy through each member of a group, the way `dialer-proxy` chains it,
  whether or not its config sets one, and probe each member alone too. A
  member that works on its own but cannot carry the proxy, like an airport
  node that blocks the proxy's server, reads `failed`, apart from members
  that are `down`; `reached` gives the chain's delay. When no member carries
  the proxy, the members that work alone read `inconclusive`, as the
  proxy's own server is the likelier fault. Groups and the proxy itself are
  `skipped`. The check records nothing: no delay, no chain verdict, no
  logbook entry. `--json` prints each member's verdict for scripts that
  prune a front group. A proxy that cannot run over another proxy's
  stream, like hysteria2, is refused (422).
- **`geodata.proxy`, an egress override for database downloads**: names
  the outbound geodata fetches ride — a `proxies:` entry or a
  `proxy-groups:` name (a `select` group dials its persisted or first
  member), or a built-in name: `DIRECT`, `COMPATIBLE`, `PASS` or
  `PASS-RULE` for direct, `REJECT` or `REJECT-DROP` for no download at
  all (case-insensitive, unless a proxy of exactly that name exists).
  Unset, the download takes the config's default route — direct in
  `mode: direct`, the `GLOBAL` group in `mode: global`, otherwise the
  last top-level `MATCH` target — then the first `proxies:` entry; a
  blank or unknown name warns and falls through to the same default.
  When the first dial through that default fails (on first boot a
  provider-fed group has no members yet), the fetch warns and retries
  once direct, a geodata-only fallback that provider and subscription
  downloads deliberately do not share. A proxy named in `geodata.proxy`,
  and a route that can reach a `dialer-proxy` chain (the proxy itself,
  a group with such a member, or a group using a proxy-provider whose
  nodes declare one), never falls back: its failure is reported
  instead.
- **The top-level `geox-url` alias**: mihomo's flat spelling of
  `geodata.url.*` is now read too, merged per key below the explicit
  block — `geodata.url.mmdb` beats `geox-url.mmdb`, which beats the
  baked-in CDN default, and `geox-url` alone (no `geodata:` section)
  is enough. Its `geoip` key is accepted and ignored with a warning:
  upstream points it at `geoip.dat`, which meow has no consumer for —
  the GeoIP MMDB URL lives under `geox-url.mmdb` or
  `geodata.url.mmdb`.
- **Encrypted DNS through a proxy** (`?proxy=NAME`, issue #67 phase 2,
  ADR-0012): `tls://` and `https://` nameserver entries accept a
  canonical `?proxy=NAME` parameter that routes the DoT/DoH exchange
  itself through the named proxy adapter — `tls://dns.google?proxy=JP`,
  `https://dns.google/dns-query?proxy=JP`, and `?proxy=` composes with
  an SNI fragment (`tls://8.8.8.8#dns.google?proxy=JP`). A proxied
  *hostname* upstream is resolved remotely by the proxy, so no local
  bootstrap lookup is needed. The spelling works on `nameserver`,
  `fallback`, `nameserver-policy`, and `proxy-server-nameserver`;
  `default-nameserver` still rejects every proxy spelling. Unknown
  proxy names stay hard errors, and a `#X` fragment that happens to
  name a configured proxy warns that `#` on encrypted entries is SNI —
  migrated mihomo-style `tls://8.8.8.8#PROXY` configs should switch to
  `?proxy=PROXY`. Plain DNS keeps `#PROXY`; `?` sections on unencrypted
  entries are rejected.
- **Gecko obfuscation for Hysteria2** (`obfs: gecko`): Hysteria2 nodes
  configured with Gecko used to fail to load; they now connect. Gecko is
  the official Hysteria 2 obfuscation (v2.10.0+) that mihomo, Surge and
  sing-box also support: Salamander, plus splitting each QUIC handshake
  packet into 2–8 randomly padded datagrams. `obfs-min-packet-size` and
  `obfs-max-packet-size` set the padded size range (defaults 512 and
  1200, at most 2048). Both ends must use Gecko; a Salamander server does
  not accept a Gecko client, nor the other way round.

### Changed

- **The `minimal` build leaves out the public-suffix list**: it was about
  570 KB of the aarch64 musl `minimal` binary, which had grown past its
  8 MiB hard cap (ADR-0007) after the YAML backend migration (#802). The
  list now sits behind a `public-suffix` feature in `full`. Without it,
  load-balance `consistent-hashing` keys a domain on its last two labels
  instead of its eTLD+1, so every `*.co.uk` host lands on one member.
  The release binaries, all built with `full`, are unchanged.
- **The release binaries serve `type: shadowsocks` listeners**: the
  Shadowsocks inbound (`listener-shadowsocks`) joins the `full` bundle, so a
  config that declares one, as mihomo's release builds accept, now starts
  instead of failing with the missing feature named. It adds about 200 KiB
  to a stripped x86_64 binary (14.80 MB to 15.01 MB), because `full`
  already links the `shadowsocks` crate for the `ss` outbound. The
  `minimal` bundle still leaves it out.
- **Proxy-tagged nameservers resolve hostname upstreams remotely**:
  a plain `udp://host#PROXY` / `tcp://host#PROXY` entry used to run a
  local bootstrap lookup for `host` at load and dial the resulting IP;
  it now hands the hostname to the proxy adapter for remote resolution
  (mihomo `newDNSDialer` semantics — the new `?proxy=` spelling on
  `tls://`/`https://` entries behaves the same). A locally unresolvable
  or poisoned upstream name no longer fails the config load, and no
  bootstrap IP is pinned into the client.
- **DoT and DoH upstreams reuse their connections** (#813): a `tls://` or
  `https://` nameserver used to pay a fresh connect and TLS handshake on
  every query that missed the cache, through a `?proxy=` adapter as well.
  Each upstream now keeps up to four idle sessions for reuse, closing one
  after 30 s idle or when the network changes. A reused session that
  fails or stalls is retried once on a fresh connection, and DoH requests
  no longer send `Connection: close`.
- **The logbook links the system SQLite on iOS and tvOS**: with the
  `logbook` feature, meow-common compiled its own SQLite (about 1 MiB) into
  every build. iOS and tvOS ship libsqlite3, and there the engine runs in a
  Network Extension with a binary size cap, so on those targets it now
  links the system library instead. An iOS or tvOS embedder that enables
  `logbook` adds `-lsqlite3` to its app's link. Every other target still
  bundles SQLite.
- **Domain patterns follow mihomo's semantics everywhere** (#795): `x.com`
  matches only `x.com`, `*.x.com` exactly one label below it, `.x.com`
  subdomains at any depth but not `x.com`, and `+.x.com` both `x.com` and
  every subdomain. Some existing configs now match fewer names:
  - a plain `fake-ip-filter` entry such as `example.com` no longer covers
    its subdomains; write `+.example.com` for the old behavior;
  - `*.foo` in `hosts` and `fallback-filter.domain` matches one label only,
    no longer `foo` itself or deeper names (it was rewritten to `+.foo`);
  - a `.x.com` entry in an upstream `.mrs` domain rule-set no longer
    matches `x.com`.

  Others now match what they always should have: `nameserver-policy` keys
  starting with `*.` or `.` take effect (they silently never matched
  before), `+.` covers the apex in sniffer `force-domain` / `skip-domain`,
  and non-ASCII entries in `.mrs` domain rule-sets load instead of being
  dropped.
- **Geodata downloads are reference-driven now**: meow no longer
  backfills all three databases at boot — a config that references none
  of them (no `GEOIP`/`SRC-GEOIP`, `IP-ASN`/`SRC-IP-ASN` or `GEOSITE`
  rules, no `geosite:` nameserver-policy key, no DNS fallback filter
  needing geoip) downloads nothing, where it previously fetched some
  21 MB through whatever happened to be `proxies[0]`. Two edges of the
  reference set moved: an enabled `dns:` section with `fallback:`
  nameservers and `fallback-filter.geoip` left at its default `true`
  now counts the Country MMDB as needed and downloads it when missing;
  and, as a narrowing, `geosite:` nameserver-policy keys under
  `dns.enable: false` no longer count, since that policy is never
  built — the download was already dead weight. Downloads through the
  default egress follow the `geodata.proxy` / last `MATCH` /
  `proxies[0]` chain described above instead of always taking the first
  named proxy. With `geodata.auto-update: true` the periodic refresh
  likewise re-downloads only the databases the startup config
  referenced — the referenced set is a startup snapshot a `PUT
  /configs` does not widen, the Country MMDB is still never a tick
  target, and an all-false set leaves the tick a no-op. A `PUT /configs`
  or subscription refresh that references a database the disk lacks
  downloads it before the reload is applied, so a newly added `GEOIP`
  rule no longer fails the reload. A referenced geosite database that
  startup could not download is retried in the background, from one
  minute apart up to hourly, instead of no-matching until restart.
- **The YAML parser is `serde-saphyr`**: the config parser links
  `serde-saphyr` 2.0.0 — a pure-Rust serde YAML implementation over the
  `granit-parser` event parser with `#![forbid(unsafe_code)]` — instead of
  `serde_yaml` 0.9.34's archived `unsafe-libyaml` (RUSTSEC-2024-0449) and
  the `serde_norway`/`unsafe-libyaml-norway` fork arrangement that
  replaced it. No libyaml-descended crate remains in the dependency tree,
  so RUSTSEC-2024-0449 stays resolved permanently. YAML anchors and merge
  keys (`<<:`) still expand with explicit keys taking precedence. The
  public `meow-config` API surface that exposes a YAML value names
  `serde_json::Value` — the public API is decoupled from the concrete
  YAML backend: `RawConfig`'s `proxies`, `firewall`, `udp` and
  `udp-timeout` passthroughs; `RawGeoDataConfig`'s `geodata-mode`,
  `geodata-loader` and `geoip-matcher`; `RawTun`'s `inet6-address`
  (parsed into `TunConfig::inet6_address`) plus its warn-only upstream
  fields; `RawListener`'s five opaque sub-option fields (`shadow-tls`,
  `res-tls`, `jls-config`, `kcp-tun`, `mux-option`);
  `RawProxyProvider`'s `override_`; `SubscriptionData::proxies`; and the
  functions in the public `proxy_parser`, `ech_dns`, `internal_http`
  and `subscription` modules that take `serde_json::Value`-holding
  parameters. An embedder reading such a passthrough field or calling
  such a function sees `serde_json::Value` and no longer needs to
  depend on the YAML backend crate at all. Routing every YAML value
  through `serde_json::Value` narrows a few pathological inputs:
  `!tag` nodes and complex (non-string-scalar) mapping keys on
  passthrough values now fail to parse; `.inf`/`.nan` literals become
  `Null`, so a `.nan` on a real-read field such as
  `tun.inet6-address` is treated as unset where it previously errored;
  and nested `serde_json::Map` mappings serialise with keys sorted.
  The serde-saphyr ingest profile narrows and shifts a few further
  pathological inputs: documents nested deeper than 32 levels are
  rejected by an in-parser budget (the cheap pre-filter still trips at
  128 — the tighter bound exists because the recursive `Value` descend
  overflows a debug stack before the old limit could); duplicate mapping
  keys now error instead of silently keeping the last value; `!tag`
  nodes in untrusted documents fail closed at every ingest point
  (including lenient subscription refreshes, which used to skip only the
  one entry); a `<<: null` merge key silently merges nothing — an empty
  map — where the old `apply_merge` errored; scalar resolution
  case-folds `TrUe`/`fAlSe`/`nUll`, resolves a leading-zero decimal such
  as `0123` as the float `123.0`, reads `1_000` as a number, and resolves
  an overflowing literal like `1e999` to `Null` like `.inf`/`.nan`; a
  non-string mapping key in a `serde_json::Value` position (`{1: x}`)
  coerces to a string; and saved configs may quote strings that spell
  YAML-1.1 booleans (`on`, `yes`) and use double quotes — a byte diff,
  semantically identical. Relative to yaml.v3 (mihomo's parser) these
  residuals split both ways: the case-folded `TrUe`/`fAlSe`/`nUll`
  spellings diverge from *both* yaml.v3 and serde_norway — yaml.v3's
  resolve table accepts only the fixed `true`/`True`/`TRUE`-style
  spellings, so the mixed-case forms stay strings there exactly as they
  did under norway — `0123` is a three-way split (yaml.v3 reads octal
  83, norway a string, saphyr `123.0`), and the genuine convergences on
  yaml.v3/mihomo are `1_000` reading as a number and the map-form
  external-tag enum (a `tproxy:` block), both of which yaml.v3 accepts
  as saphyr does.
- **Quote a number-like `password` in proxy entries**: `proxies:`
  entries, proxy-provider payloads and subscriptions are read as untyped
  YAML values, and the new parser reads an unquoted `password: 000000` as
  a number, where 0.26.1 kept it as the string `000000`. A node whose
  `password`, `psk` or other string field holds a number is skipped with
  a warning (in `proxies:` under `strict: true`, it fails the config), as
  a node with `password: 123456` already was; an HTTP or SOCKS5 node
  whose username and password are both numbers connects without
  authentication instead. Write `password: "000000"`. Typed fields of the
  config document, such as `secret`, keep the value as written.
- **`nameserver-policy` key order is now the lookup priority** (mihomo
  `parseNameServerPolicy`/`makePolicy` parity): the policy is a
  document-ordered arm list — a run of consecutive domain keys (`bare`,
  `+.`, `*.`, `.`) merges into one domain-trie arm and each
  `geosite:`/`rule-set:` key appends a matcher arm — and a query takes
  the first matching arm, so a `rule-set:`/`geosite:` key written before
  a domain key now shadows it where previously every domain key silently
  outranked every matcher. Inside one domain arm the usual trie
  specificity still decides (exact > `*.` > `.` at the deepest node),
  but two keys landing on the same trie slot — e.g. `x` versus `+.x`,
  which both write `x`'s exact slot — now resolve to the document-last
  writer, so the apex of `+.x` no longer always loses to a bare `x`:
  previously the bare `x` held fixed exact-tier priority (the exact
  map was consulted before the wildcard trie) regardless of key order.
  What was genuinely arbitrary — wildcard keys colliding on one slot
  (`+.x` versus `.x`) and the order among `geosite:`/`rule-set:`
  matchers — fell to hash-map iteration order, a per-startup coin
  toss the document order now fixes as well. Because the flip can
  silently reroute an existing config, loading one now logs a warning
  for each bare or `+.` key written after a `geosite:`/`rule-set:` key
  that already matches it with different nameservers (move the domain
  key above the matcher to keep its old priority). A matcher key
  skipped in lenient mode (no geosite DB, an empty name, an unsupported
  prefix) still closes the open domain arm, so the domain keys around
  it keep the precedence they get once it loads. A YAML-literal duplicate
  key is a hard parse error (`duplicate mapping key: …`) — every
  ingest path goes through `parse_raw_yaml`, which rejects it at the
  parser layer before the map is built; the
  first-position/last-value fold (mihomo `orderedmap.Set` parity) only
  decides duplicates from non-literal sources, such as a
  programmatically built map or the expanded segments of a comma-mixed
  key. Two latent defects fall out of the change: a
  bare-key policy entry now matches a case-variant query (`CORP.EXAMPLE`
  hits a `corp.example` key — the old exact map compared
  case-sensitively), and the save path (`save_raw_config` — e.g.
  `POST /api/config/save`, or the subscription-refresh persist) writes
  the section back in document order instead of
  reshuffling it on every save. For embedders: `RawDns::nameserver_policy`
  is now `Option<RawNameserverPolicy>` (`IndexMap<String, RawNspValue>`)
  instead of `Option<HashMap<..>>`, and note that `IndexMap`'s `==` is
  order-insensitive — the DNS-rebuild comparison in meow-api compares it
  pairwise. The `NameserverPolicy::insert_exact`/`insert_wildcard`
  compatibility shims now normalize every pattern kind (`+.x`, padded or
  uppercase input) into the open domain arm where they used to
  literal-store it.
- **The TUN device's default address is the fake-IP range's first /30**:
  without `tun.inet4-address`, the device took `172.19.0.1/30`, inside
  the private ranges Docker hands its networks. On a host with a Docker
  network on `172.19.0.0/16` (often the second compose network), meow
  took that network's gateway address and routed its first containers
  into the TUN, so the host could no longer reach them. Like mihomo, the
  default is now the first /30 of `dns.fake-ip-range`: `198.18.0.1/30`
  for the default range, an address the fake-IP pool never hands out.
  With `dns-hijack`, the resolver meow points the system at on Linux and
  macOS moves from the fake-IP gateway to the next reserved address
  (`198.18.0.2` by default) whenever the device itself holds the
  gateway. An explicit `inet4-address` is used as before. For embedders,
  `meow_config::parse_tun_config` takes the fake-IP range as a third
  argument (`RawConfig::fake_ip_range`), and
  `meow_config::default_tun_inet4_address` derives the default.
- **`tun.auto-route: true` captures all traffic, DNS included** (#375):
  with `auto-route` unset or `true`, the TUN routed only the fake-IP range
  into the device and `dns-hijack` was off, so `tun.enable: true` alone
  captured nothing until `dns-hijack` was added and the system resolver
  pointed into the range, and IP-literal traffic was never captured. On
  Linux, macOS and Windows `true` now does what `auto-route: global` did:
  everything the host sends goes into the device (IPv6 too with
  `inet6-address`), and meow's own sockets are bound to the physical
  interface. `dns-hijack` is on unless set to `[]`, so in fake-ip mode
  meow also points the system resolver into the fake-IP range; on Windows
  that binds a loopback DNS server on port 53, and startup fails if
  something else holds the port. `auto-route: fake-ip` keeps the old
  scope. On Linux the device's default routes now live in a routing table
  of meow's own, and policy rules (priorities 9200 to 9205) send it only
  the traffic the host originates: replies on connections the host
  accepted from other networks (SSH, `allow-lan` listeners,
  `external-controller`) no longer vanish into the device, DNS to a LAN
  resolver is still captured, and forwarded traffic keeps the main table,
  where the fake-IP range is routed into the device. A kernel without
  policy routing gets the split default routes as before. For embedders,
  `TunRouteMode::default()` is the platform's `true` scope and
  `TunConfig::default()` has `dns_hijack: true`.
- **`strict: true` no longer lets a remote feed stop meow from starting**
  (#825): under `strict: true`, a malformed payload from an `http:`
  proxy-provider, a subscription or their on-disk cache failed startup,
  while a failed download of the same provider only warned, so a
  third-party feed decided whether meow started, and the fetch deadline
  made the outcome depend on timing. Such a provider now registers empty,
  warns and retries in the background, as a failed download already did.
  Defects in what the operator wrote stay fatal: the config document
  itself and `file:` or `inline:` provider payloads. `-t` now loads
  `file:` proxy-providers too, so it fails exactly when startup would,
  and `PUT /configs` answers 400 and commits nothing when a new `file:`
  provider's payload fails strict validation (`?force=true` still applies
  it, with that provider empty). Without `strict`, a remote rule-provider
  whose payload is malformed now stays registered, empty, and retries,
  where it used to be dropped.

### Removed

- **The unconditional startup geodata fetch**, from the meow-app
  library surface: `geodata_fetch::run_on_startup`, `fetch_missing`,
  `compute_targets` and `GeoTarget` are gone — the boot-time sweep that
  downloaded every missing database whether or not the config used it.
  Embedders driving the crate's FFI should drop those calls; startup
  fetching now happens inside the config build, gated on what the
  config references.

### Fixed

- **`parse_raw_yaml` keeps the ADR-0007 binary shrink without the
  `serde_json::Value` intermediate** (PR #827 follow-up): the config
  document still parses exactly once with `serde-saphyr`, but into a
  span-carrying, document-ordered `yaml_tree::YamlNode` tree that a
  compact handwritten `serde::Deserializer` walks into `RawConfig` —
  instead of a `serde_json::Value` round-trip plus a second overlay
  parse. That restores the direct-path behavior the intermediate had
  lost: `hosts:` and `dns.nameserver-policy:` keep YAML document order
  (the overlay could only re-read them for a narrow field list), scalar
  coercions like `port: "7890"` and `secret: 123456` apply again, an
  unquoted number-like value reaches a typed string field as written
  (`secret: 000000` stays `000000`, a proxy-provider's `filter: 01`
  stays `01`; `proxies:` entries are untyped, see the quoting note under
  Changed), typed
  errors carry `line N column M` plus a `dns.fallback-filter.geoip`-style
  field path, non-finite floats reach typed `f64` fields instead of
  collapsing to `null`, and a top-level sequence can no longer fill
  `RawConfig` positionally. Merge expansion, duplicate-key rejection,
  tag refusal, strict booleans and the depth budget stay with saphyr's
  single event stream, and the explicit-tag verdicts the one-pass
  resolution would otherwise erase are re-enforced from the tag each
  node retains (`port: !!str 7890` still fails `invalid u16`,
  `secret: !!int 42` still fails `cannot deserialize tagged scalar into
  string`). Subscription, proxy-provider and rule-set payloads keep the
  `serde_json::Value` ingest (`parse_yaml_value`), whose `BTreeMap` key
  order is unchanged.

  The tree carries each scalar's *resolved* form (string targets slice
  the source spelling back out of the document), which shifts a few
  pathological edges relative to the direct saphyr path, all
  intentional:

  - Duplicate map keys are refused in two layers. serde-saphyr rejects
    them at *parse* time — integer keys by resolved value (`0x1F` and
    `31` collide even though the spellings differ), every other scalar
    kind by its canonical tag plus de-quoted text. Untagged scalars all
    carry the `str` tag, so `true` and `"true"` collide, as do `"a"`
    and `'a'`, while `TrUe`/`"true"` and `1.0`/`1.00` stay distinct on
    spelling alone; an explicit non-string tag keeps its own tag, so
    `!!bool true:` does not parse-collide with `true:` (the key's tag
    check rejects it later instead). Keys that survive the parser but
    would deliver identical text to a `String`-keyed map
    (`{1: a, "1": b}` — an `Int` and a `Str` saphyr keeps apart, both
    reading as `"1"`) are then rejected by the tree's own duplicate
    check, also with `duplicate mapping key`, instead of the second
    silently overwriting the first.
  - A negative-zero literal (`port: -0`) resolves to integer `0` before
    the tree sees it, so an unsigned field accepts it where the direct
    path's text parse rejected the `-` prefix.
  - `f64`-overflowing literals (`1e999`) land on the same non-finite
    `Float` node the named `.inf`/`.nan` spellings produce, so a typed
    `f64` field could no longer reject just the overflow forms — latent
    only, since no `Raw*` field is float-typed.
  - `!!timestamp` scalars fail at *parse* time, before the tree exists:
    the typeless read that materializes each node refuses a tag that
    cannot parse into a string, so `port: !!timestamp 7890` fails with
    `cannot deserialize tagged scalar into string` whatever target the
    value would feed — the direct path's text parse had accepted it.
    `!!binary` scalars stay accepted as strings (the
    `ignore_binary_tag_for_string` option) but still have no byte-decode
    path — as before, no `Raw*` field is byte-typed. Setting aside the
    non-specific `!`/`!!` marks (they reach the tree untyped, forcing
    string resolution) and `!!binary` above, `!!value` on the exact `=`
    mapping key is the remaining non-core tag a document can reach the
    tree with; it parses as an untagged, string-compatible key, as it
    did before the tree.
- **`?proxy=` detection is now ASCII case-insensitive** —
  `?Proxy=`/`?PROXY=` on `tls://`/`https://` nameservers hard-error at
  config load instead of silently leaking the proxy name into the DoH
  request path.
- **A `proxy=` key stranded in a non-last `?` section hard-errors**:
  previously it rode inside the DoH request path and leaked the proxy
  name to the upstream on every query; config load now fails with
  `'proxy=' must be the last query parameter`. A path that legitimately
  needs the key percent-spells it (`?%70roxy=`).
- **A whitespace-padded or miscased `?proxy=` key hard-errors**:
  `? proxy=P` / `?proxy =P` / `?Proxy=P` used to slip the `proxy=` key
  check (which anchored at the segment start), so the padded key — and
  the proxy name — rode inside the DoH request path. Key detection now
  trims whitespace around the key and is ASCII case-insensitive; a
  non-canonical spelling still marks the parameter section, then fails
  `InvalidParams` with a targeted hint. Whitespace *inside* a key
  (`?p roxy=`) and percent-spellings (`?%20proxy=`) stay path material.
- **`hosts:` YAML document order is now preserved**: same-slot collisions
  (`x` vs `+.x`, `.x` vs `+.x`, case/whitespace variants that normalize
  together) resolve to the document-last writer — mihomo `setData`
  parity, previously a per-startup coin flip — and saved configs no
  longer reshuffle `hosts:` keys. For embedders: `RawConfig::hosts` is
  now `Option<RawHosts>` (`IndexMap<String, HostsValue>`) instead of
  `Option<HashMap<..>>`, and note that `IndexMap`'s `==` is
  order-insensitive — the DNS-rebuild comparison in meow-api compares
  it pairwise.
- **meow-cli reads a plain-scalar `secret` as its source spelling**:
  the `secret:`/`external-controller:` keys of the config file meow-cli
  loads (`-f`/`--config`; the daemon-published controller file was never
  misread) are now deserialized as `Option<String>`, so a plain numeric
  or boolean spelling (`secret: 012345`, `secret: 0x1F`,
  `secret: 000000`) reaches the CLI exactly as written — the same text
  the daemon's `parse_raw_yaml` delivers into `RawConfig::secret`.
  Previously the CLI read them through `serde_json::Value` and
  re-serialized the resolved number (`012345` → `12345.0`), sending a
  `Bearer` secret the daemon did not write and 401-ing every call.
  Two collateral shifts, both toward the daemon's own verdicts:
  container-valued `secret:`/`external-controller:` keys now hard-error
  instead of silently dropping to `None`, and spellings the old read
  discarded — `secret: true`, f64 overflows like `123e4567` — are now
  delivered, matching what the daemon accepted all along.

### Security

- **`zstd` 0.14.3 for `.mrs` rule sets and geosite**: meow-rules moves from
  zstd 0.13.3 / zstd-safe 7.3.0 to 0.14.3 / 8.2.0, which are patched for
  RUSTSEC-2026-0391 and RUSTSEC-2026-0395 to -0406. None of them is
  reachable here: meow decodes each payload with a fresh
  `zstd::stream::read::Decoder`, which the one decoding-side flaw (-0403,
  legacy frames) spares, and never uses context reuse (`with_context`),
  dictionaries, the seekable format, multithreaded compression or
  dictionary training. The bundled libzstd stays 1.5.7, and no code
  changes.
- **Distrust the compromised eMudhra intermediates by key**: every
  chain-verifying TLS client (`TlsLayer` for TLS proxies, DoH/DoT,
  subscriptions and rule/geodata fetches; the hysteria2 and TrustTunnel
  QUIC configs; restls) now rejects a chain containing any of the eight
  eMudhra "G3B" / "G3C" intermediate keys whose private keys can be
  recovered from the certificates (Mozilla bug 2083449), with
  `X509_V_ERR_CERT_REVOKED`. 0.26.0 removed their browser-trusted root,
  emSign ECC Root CA - G3; this also closes the paths that root removal
  does not, such as a `ca` / `ca-str` bundle that still carries that root
  or Sectigo's AAA Certificate Services (which cross-signed the same keys).
  meow checks no OCSP, CRLs or CT, so this list plays the role of Firefox's
  OneCRL and Chrome's CRLSets. Matching is on the SubjectPublicKeyInfo, so
  cross-signs and re-issues of those keys are covered. A pinned certificate
  `fingerprint` still replaces CA validation and is not filtered.

## [0.26.1] - 2026-10-21

### Changed

- **Dependency refresh**: `Cargo.lock` re-resolved to the latest
  semver-compatible versions of its dependencies, so release binaries
  pick up upstream bug and security fixes. Held back: `boring` /
  `boring-sys` / `tokio-boring` at 5.2.0 (5.3 deprecates the AEAD in-place
  API the VMess, VLESS-encryption and Snell ciphers use), `shadowsocks` at
  1.24.0 (1.25 needs rustc 1.91 and pulls in a second crypto library,
  aws-lc), and `h2` at 0.4.18 (0.4.19 breaks TrustTunnel's empty-frame
  handling on reused sessions).

## [0.26.0] - 2026-10-21

### Added

- **`PATCH /configs` turns TUN on and off without a restart**: a mihomo
  GUI's TUN switch, Clash Party's for one, sends
  `PATCH /configs {"tun": {"enable": true}}` and never restarts the core,
  but the PATCH only took `mode` and `log-level`, so the switch did nothing
  and still answered 204. A `tun` object is now merged over the committed
  `tun:` section and the listener is started, stopped or restarted from the
  result, the same way `PUT /configs` applies a `tun:` change, matching
  mihomo. It takes the keys meow implements (`enable`, `device`, `mtu`,
  `inet4-address`, `inet6-address`, `auto-route`, `outbound-interface`,
  `dns-hijack`, `udp-timeout`) and ignores the others, such as `stack` and
  `strict-route`; unlike mihomo, an omitted `enable` keeps the current state
  rather than turning TUN off. A section the listener cannot parse answers
  400 and applies nothing. A TUN that fails to start, for lack of
  permission to create the device or in a build without TUN, is turned off
  again as on a reload, and the PATCH answers 500 with the reason.
  `GET /configs` now reports `tun` as well, with `enable` saying whether
  the listener runs. Like a patched `mode`, the change is kept in memory
  until the config is saved.

- **`provider-name` on every proxy in the API**: `GET /proxies`, the group
  routes and `GET /providers/proxies` now report, on each proxy, the
  proxy-provider that supplied it, or `""` for `proxies:` entries, groups
  and the built-ins, matching mihomo. GUIs such as Clash Party read it to
  send a provider node's delay test to the provider route; without it they
  probed `/proxies/{name}/delay`, got a 404 and showed every provider node
  as timed out. `GET /proxies/{name}` and `GET /proxies/{name}/delay` also
  resolve a provider node now (a meow extension; mihomo returns 404), so
  clients that probe each member of a `use:` group there, like meow-android
  and meow-ios, get a real delay. A `proxies:` entry wins over a provider
  node of the same name, and between providers the first by name wins.

- **Proxy-group `hidden:` and `icon:`**: both keys are parsed and reported
  on every group in `GET /proxies` (`false` / `""` when unset), matching
  mihomo, so GUIs can leave hidden groups out of their list and show a
  group's icon. Routing ignores both.

- **Proxy providers report their plan usage** (`subscriptionInfo`):
  `GET /providers/proxies` and `GET /providers/proxies/{name}` include the
  traffic and expiry an `http` provider's server sends in its
  `subscription-userinfo` response header, as
  `"subscriptionInfo": {"Upload", "Download", "Total", "Expire"}`, the way
  mihomo does, so dashboards such as Clash Party, zashboard and metacubexd
  show how much of a plan is used and when it ends. The last fetch the
  provider accepted decides: one without the header drops the field, a
  failed one keeps it. The usage is kept next to the provider cache
  (`<path>.subscription-userinfo`), so a restart that starts from the cache
  reports it before the first refetch. `file` providers have none.

### Changed

- **Rule providers report their format under mihomo's names**:
  `GET /providers/rules` and `GET /providers/rules/{name}` echoed the
  `format:` string as written in the config (`yaml`, `TEXT`, or `yaml`
  when absent), while mihomo panels switch on `YamlRule`, `TextRule` and
  `MrsRule`. `format` is now one of those three, and it is the format the
  payload actually parsed as: an undeclared set is `YamlRule`, and an MRS
  payload found by its magic bytes is `MrsRule` whatever was declared.
  `format:` in the config stays case-insensitive. A client that matched
  the old lower-case strings needs to accept the new names.

### Fixed

- **Connection metadata always carries `dscp`**: `GET /connections` left
  `metadata.dscp` out when the inbound saw no DSCP, and mihomo dashboards
  read it unconditionally. It is now always a number, `0` when there was
  none, as in mihomo. A flow without a DSCP still never matches `DSCP,0`,
  and the connection table now keeps a DSCP an inbound did record.
- **Group delay tests keep the members that answered**:
  `GET /group/{name}/delay` returned 504 as soon as one member timed out,
  so panels showed a whole group as timed out over one slow node, and a
  member that failed for another reason came back as `0`. The answer now
  maps each member whose probe passed within `timeout` to its delay and
  leaves the rest out, as mihomo does; it is a 504 only when no member
  passed, an empty group included.
- **A GUI's own GeoIP and ASN databases are used**: mihomo GUIs such as
  Clash Party copy the country database into the home directory as
  `country.mmdb` and the ASN database as `ASN.mmdb`, while meow looked
  only for `Country.mmdb` and `GeoLite2-ASN.mmdb`. It downloaded its own
  copy of each at startup instead (the country database only on a
  case-sensitive filesystem such as Linux's), and when that download failed
  a config with a `GEOIP` or `IP-ASN` rule did not load. The country
  database is now found under any capitalisation of `Country.mmdb`, and
  `ASN.mmdb` stands in for a missing `GeoLite2-ASN.mmdb`; a database meow
  downloads keeps meow's names.

### Security

- **emSign ECC Root CA - G3 is no longer trusted**: the private keys of
  eight eMudhra intermediates (EM DV/OV/EV TLS CA - G3B and G3C, and their
  code-signing siblings) can be recovered from the certificates themselves,
  so anyone could issue a certificate for any name under them
  ([eMudhra incident](https://emudhra.we-have-a-problem.com/), Mozilla bug
  2083449). meow trusted them through emSign ECC Root CA - G3, which
  cross-signs emSign Root TLS CA - G3. Every certificate check uses the
  Mozilla roots built into the binary, never the operating system's store,
  and checks neither Certificate Transparency nor revocation, so the browser
  and OS fixes did not reach it. An attacker on the path could impersonate
  a TLS proxy server (Trojan, VLESS, VMess, AnyTLS, Hysteria2, TrustTunnel,
  HTTP or SOCKS5 over TLS, the v2ray and gost plugins), a subscription,
  rule-provider or geodata URL, or a DoH/DoT upstream. Connections that use
  REALITY, pin a certificate `fingerprint`, or don't use TLS were not
  affected. meow now requires `webpki-root-certs` 1.0.10, which drops that
  root. The other root the compromised intermediates chain to, Sectigo's
  AAA Certificate Services, was never in meow's store. `rustls-webpki`
  moves to 0.103.16 for RUSTSEC-2026-0382, the same incident; only the
  test TLS servers link it, so no release shipped it.

## [0.25.0] - 2026-10-20

### Added

- **Logbook** (`GET /logbook`, `DELETE /logbook`, a meow extension): a
  persistent record of the engine events worth reading later, the way
  Surge's Logbook sits next to its log. It keeps starts and stops, runs that
  ended without a clean stop (a crash, a kill, a power cut), config reloads
  and API edits, subscription, proxy-provider, rule-provider and geodata
  updates and their failures, listeners that did not start, outbound
  interface changes, and `dialer-proxy` chains changing the member that
  carries them, failing their health check through every member tried, or
  taken down by their own dial failures between health checks.
  Repeats of a failure fold into one entry with a count.
  Entries are kept in an SQLite database, `<home>/logbook/logbook.db`, for
  7 days and 2 MiB, and survive restarts and crashes; the API filters by
  level, kind and subject, pages back with `before` and polls with
  `since`, and an app's UI in another process can read the database
  directly. The logbook never records the destinations of user traffic,
  and records rule edits by index, not rule text. On by default;
  `logbook: {enable: false}` turns it off. It bundles SQLite (about
  1 MiB), so it is in the `full` build and the release binaries but not in
  `minimal`, where `GET /logbook` reports `enabled: false`. Details, the
  schema and the event kinds are in ADR-0014.

- **`dialer-proxy` groups skip members that cannot reach the chained
  server**: a member of a `url-test`, `fallback` or `load-balance` group can
  pass the group's URL test and still be unable to reach the server of the
  outbound chained through it, for example when an airport's audit rules
  drop the port. A lazy front returns before the remote side connects, so
  the chain failed as `Connected in 0 ms` followed by EOF or a broken pipe,
  and the group kept picking the member. The group now skips the member for
  that server once two chains in a row close before any reply, or once the
  health check's chain probe fails through it. The probe runs after each
  sweep, starting with the group's pick, and stops when 3 members pass, at
  most 12 probes per server. Blocks back off from 5 minutes to 6 hours and
  clear on any success, and the rest of the group's traffic keeps its
  normal pick. There is no config change and
  no mihomo equivalent. UDP chains and the relay-based fallback wrapper
  (`anytls`, `hysteria2`, `ss` with an external plugin) are not covered.

- **A chained outbound stays in its group when its front hop fails**: an
  outbound with `dialer-proxy` first in a `fallback` group (an own server
  chained through an airport's `url-test`) left the group whenever the
  front hop failed, not the server: one failed health-check probe through
  a bad front member took it out until the next sweep, and a front member
  refusing a connection marked it dead at once. Now:
  - A `url-test` group keeps an outbound's chains on the member that last
    carried them, the outbound's carrier, while that member is alive and
    not blocked for its server, instead of following the fastest member
    to the test URL. They move only when the carrier fails, or its group
    marks it down. A `fallback` group keeps its order: chains return to
    an earlier member once it is no longer blocked.
  - A chained outbound that fails its health check is checked through up
    to 3 other members of its `dialer-proxy` group (the carrier first,
    each over a fresh connection) before it is taken for down. The member
    its own probe went through counts as tried, not dialled again. When
    one reaches the server, the outbound stays up, the members that
    failed are blocked for that server, and the one that reached it
    carries the chains.
  - A dial whose front hop fails to connect counts against the front
    group's member, not against the chained outbound in the group dialling
    it, while the front group has another live member left. So does a
    chain that closes before any reply through a member that was not yet
    the outbound's carrier: a burst of such chains strikes the member, not
    the outbound. A carrier's failure still counts against the outbound,
    since its server is then the likelier fault, and so does the failure
    of the front group's last live member, at once rather than after that
    member is given up on.
  - At most 3 members take the blame for one server in a row. When a 4th
    member fails it too, with none reaching it in between, the server is
    the likelier fault: its failures count against the outbound and block
    no member, until a member reaches it again. Without the bound, a
    server that was down struck every member of the front group in turn,
    and a front member that reports the refusal in its dial (hysteria2)
    was marked dead, all before the outbound left its group. A member the
    group dials with every usable one blocked for the server is its last
    resort, and its failures count against the outbound too: blocks left
    from an earlier outage, or a group of 3 members or fewer, no longer
    leave too few members to fail the server in a row.
  - The 5 s dial deadline is judged the same way: a front member whose
    dial hangs times out inside its own group's dial, which counts it, and
    a chained handshake left unanswered until the deadline (a member that
    black-holes the server's port) fails like a chain closed before any
    reply. Before, an expired dial always counted against the chained
    outbound.
  - A chain probe round in which no member reaches the server blocks none
    of them: the server is the likelier fault, and its members would
    otherwise all be blocked when it comes back. A round probes members
    blocked for the server too, so a passing probe clears a block early;
    one that fails again stays blocked without its backoff growing each
    round.
  - A chained outbound that is down comes back as soon as a chain probe
    of its `dialer-proxy` group reaches its server through any member:
    the probe ran the outbound's own protocol to the test URL, so its
    delay is recorded and the groups holding the outbound take it back,
    rather than at their own next health check.

### Fixed

- **Windows TUN works as soon as it reports ready**: Windows kept a new
  Wintun address tentative while it checked the address for duplicates, and
  a tentative address cannot send packets, so DNS and traffic right after
  startup or a configuration reload could fail. meow now turns that check
  off on its own adapter and creates the addresses ready to use. An adapter
  reopened after an unclean shutdown has the stale addresses it still
  carries replaced, IPv6 ones included even when no IPv6 address is
  configured. An address another adapter still holds now fails the attempt
  instead of leaving the device half-configured, and later retries move to
  other IPv4 and IPv6 addresses.
- **Another resolver's fake IP dials the sniffed name**: when a phone on a
  LAN with a Surge (or Clash) gateway resolves a name while the VPN is down,
  the app caches the gateway's fake IP from 198.18.0.0/15. Once the VPN is
  back the flow reaches the tunnel with that literal and no name, matches
  by IP and goes to a proxy, which cannot reach the range, so the
  connection hangs until the app re-resolves. Such a destination, outside
  the tunnel's own fake-IP range and with no snooped name, now dials the
  name the sniffer saw, as a stale address in the own range already did,
  and the connection notes say so. The literal is dropped whatever
  `override-destination` says, including on the tproxy listener, so IP
  rules and DIRECT use the name's real address; real addresses keep their
  literal.
- **`handle_tcp` sniffs flows it cannot name**: inbounds that hand the
  tunnel a raw netstack stream (the TUN listener, the Android client's
  tun2socks) had no sniffer, so an unmapped address in the own fake-IP
  range was dropped and another resolver's fake IP black-holed. For those
  flows only, `handle_tcp` now reads the client's first bytes for up to
  200 ms, takes the TLS SNI or HTTP `Host` as the sniffed name, and relays
  the bytes upstream first. Every other flow is relayed unread, and
  callers need no change.

## [0.24.0] - 2026-10-18

### Added

- **Traffic per proxy** (`GET /statistics`): the upload and download totals
  plus the bytes each proxy carried since the tunnel started, TCP and UDP,
  for a client's statistics screen. A group's traffic counts at the member
  that carried it (the `chains[0]` of `/connections`); a proxy keeps its
  totals after its connections close, and after a reload removes it. The
  member of a `dialer-proxy` group also counts the front hop it carries for
  the outbound chained through it, TCP and UDP, so the node in the middle
  of a chain shows its traffic too, health probes and downloads through the
  chain included; the upload and download totals still count each
  connection once.
- **Connection notes name the `dialer-proxy` hop**: the policy path stopped
  at the outbound that owns the `dialer-proxy`, so a connection never showed
  which member of the dialer group carried it. Each front-hop dial now adds
  a note such as `Dialing ss.example.com:8443 via dialer-proxy fast → HK-01
  (Vless)`, one per hop when chains nest. `chains` in `/connections` is
  unchanged and still matches mihomo.

### Fixed

- **UDP traffic counts toward the totals**: only TCP relays added to the
  upload and download totals, so `/traffic`, the `/connections` totals and
  every client speed or usage figure built on them left out QUIC and every
  other UDP flow. Each inbound now dials its UDP flows through one tunnel
  helper that counts their payload, except for flows sent to REJECT or PASS,
  which drop it.

## [0.23.1] - 2026-10-17

### Fixed

- **meow-transport builds for iOS and tvOS again**: kcptun's `dscp:` option
  called socket2's `set_tclass_v6` on every Unix target, but socket2 only
  provides it on Android, Linux, macOS, the BSDs, Fuchsia and Cygwin. Since
  kcptun joined meow-proxy's default features in 0.22.0, meow-transport has
  failed to compile for `aarch64-apple-ios` / `aarch64-apple-tvos`. The call
  is now limited to the targets socket2 supports; elsewhere the IPv6 traffic
  class is skipped, as it already was on Windows, and the IPv4 DSCP is still
  applied.

### Security

- **`zip` 9 for `external-ui-download`**: meow-config's opt-in dashboard
  download moves from zip 2.4 to 9.0, which is patched for RUSTSEC-2026-0367,
  -0368 and -0369. Those advisories are in zip's own `extract()`, which
  meow-config never called: it writes each entry itself, skips names that
  would leave the target directory, creates no symlinks and applies no stored
  permissions. The feature is off in every release bundle.

## [0.23.0] - 2026-10-16

### Added

- **Per-connection notes** (`connection-notes: true`, off by default): the
  tunnel records a short, timestamped account of how it handled each TCP
  connection — the inbound and owning app, the fake-IP reversal, every DNS
  lookup a rule needed (upstream, answer or error, and how long it took), the
  rule that matched, the dial result and how the relay ended. The new
  `GET /connections/{id}` endpoint (a meow-rs extension) returns the
  `/connections` entry plus its `notes`, and keeps answering for the last 256
  closed connections that recorded notes, so short or failed flows can still
  be explained. `/connections` itself is unchanged. Embedders can toggle the
  recording with `Tunnel::set_connection_notes`.

- **Inbound-supplied process identity for embedders**:
  `meow_common::process_lookup::enable_inbound_process_info()` declares that
  the embedder's inbound fills `Metadata::process` / `process_path` / `uid`
  before dispatch. PROCESS-NAME, PROCESS-PATH and UID rules then stay live on
  platforms without a native process lookup (Android) and match those fields
  as supplied, so an Android VPN that resolves each flow's owner through
  `ConnectivityManager.getConnectionOwnerUid` can route by package name or
  app uid. Default behaviour is unchanged.

- Opt-in TrustTunnel client outbound (`--features trusttunnel`):
  authenticated CONNECT, TCP half-close, bounded pooling and IPv4/IPv6 UDP
  multiplexing over HTTP/2, plus the specification's per-stream `user-agent`
  (`platform` / `app-name`) and operator-declared `headers` with re-rolled
  `<random-string(N)>` padding. `--features trusttunnel-h3` adds the HTTP/3
  transport (`quic: true`) on the same vendored BoringSSL as hysteria2, with
  no second crypto library. See `docs/specs/proxy-trusttunnel.md` for
  configuration and explicit compatibility limits (proposal #727).

- **OpenWrt x86_64 packages** (issue #725): releases and alpha prereleases
  now ship `meow` `.ipk` and `.apk` packages for OpenWrt's x86/64 target
  (architecture `x86_64`), built from the existing static
  `x86_64-unknown-linux-musl` binary, so `luci-app-meow` can be installed on
  x86 OpenWrt.

### Fixed

- **simple-obfs HTTP sends an empty `Host` for hosts Go would reject**:
  subscriptions write `obfs-opts: {mode: http, host: /}` to get the empty
  `Host:` header mihomo emits (Go's `Request.Write` blanks an invalid one),
  but meow sent `Host: /:8443` verbatim. Behind a `dialer-proxy` whose
  server sniffs HTTP and routes by `Host` (seen with airport VLESS nodes),
  that sent the flow to a bogus target, so such a Snell or SS node worked in
  mihomo and failed in meow. A host with a byte outside Go's valid set now
  yields an empty `Host`, as in mihomo; ordinary hosts are unchanged.

- **`/connections` reports the app that opened a flow**: `metadata.process`,
  `processPath` and `uid` were blanked when a connection was registered, so
  an inbound that supplies them (an Android VPN) never showed the owner.
  They are now kept, as in mihomo.

- **`/connections` shows the node a group actually uses**: a flow whose
  rule targets a proxy group now records every group's selected member in
  `chains`, leaf first like mihomo (`["HK-01", "Auto", "Proxy"]`), instead
  of only the rule's group name, so dashboards and clients can tell which
  node carries it. The chain is read when the flow is registered by peeking
  each group's current pick (round-robin does not advance), and is skipped
  entirely when connection details are not tracked (no external
  controller).

- **Bare IPv6 nameserver addresses** (#738): an unbracketed IPv6 literal in
  any nameserver list is now taken as the whole address on the transport's
  default port. The parser used to split on the last colon first, so
  `2402:4e00::` failed with `InvalidPort("")` and `::1` / `tls://::1` were
  read as host `:` on port 1. Bracketed `[addr]:port` keeps its explicit
  port.

- **LuCI notifications on OpenWrt 23.05 and 24.10.0**: configuration
  validation/saves, service actions, and client updates no longer report
  failure after succeeding when `ui.addTimeLimitedNotification()` is
  unavailable (it first shipped in 24.10.1). Newer LuCI versions keep using
  the native API; older versions use timed `addNotification()` banners that
  keep their `info` styling.

- **Proxy-provider startup no longer waits on the feed**: an HTTP
  provider with a parseable on-disk cache now starts from it without a
  request and is refetched in the background right after startup (mihomo
  reads its local file first too); providers without a cache fetch
  concurrently instead of one after another. A provider whose first fetch
  fails starts empty and is retried with backoff (5 s doubling to 5 min)
  until a fetch lands, instead of leaving its `use:` groups empty until
  `interval` — or for good when it has none. Embedders that must not block
  their startup on a third-party feed (a mobile VPN cannot bring its tunnel
  up before `load_config` returns) can bound the wait with
  `meow_config::set_provider_fetch_deadline`; stragglers then land in the
  background. Embedders should replace their post-publish
  `take_deferred_initial` → `acquire_initial` loop with
  `meow_config::proxy_provider::spawn_deferred_initial_fetches`.

- **Rule-provider startup no longer waits on the feed**: HTTP rule-providers
  get the same cold-start treatment. A provider with a parseable on-disk
  cache starts from it without a request, whatever its `interval` (it was
  remote-first with none), and is revalidated in the background once the
  cache is older than `interval`. Uncached providers download concurrently
  and once per startup — each failing provider used to be fetched three
  times in a row across the load passes, so two unreachable feeds held
  startup for 45 s instead of 15 s. A provider whose first fetch fails
  starts empty and is retried with the proxy-provider backoff until a fetch
  lands, instead of matching nothing until `interval` — or for good when it
  has none. `set_provider_fetch_deadline` now bounds the rule-provider wait
  too, and a download still running at the deadline lands in the background.
  `rule_provider::PrefetchedPayloads` is now a struct (build it with
  `PrefetchedPayloads::new()` / `insert`, read it with `iter()`); the
  retries start from `RefreshSupervisor::reconcile`, which embedders already
  call.

- **TCP benchmark measurements** (issue #746): disable Nagle on the harness
  client and echo sockets to reduce macOS loopback tail stalls, reject
  incomplete echoes, and add an interleaved comparison runner with retained
  samples and a three-trial throughput report.

- **WebSocket tunnel stability**: large and repeated writes now respect
  bounded sink backpressure, and Ping replies flush correctly when a
  read-only tunnel recovers from write backpressure.
- **Mux connection cleanup**: successful TCP and UDP stream opens no longer
  retain physical connections after idle eviction or pool shutdown.
- **muxcool UDP compatibility**: reject outgoing datagrams larger than
  Xray's 8 KiB packet limit before transmission, preserving other streams
  on the shared mux session.

- **`log-level:` in the config file now applies at startup** (issue #729).
  The field was parsed into `Config` and echoed by `GET /configs`, but the
  tracing filter was only ever built from `RUST_LOG` (defaulting to
  `info`) — a configured `log-level: debug` produced INFO-only output
  until a runtime `PATCH /configs` set it, and the PATCH was lost on every
  restart. The configured level is now applied once the raw config is
  loaded — before `build_config`, so parse/provider diagnostics already
  respect it — and `PUT /configs` applies the level when the committed
  document actually changes it, so `GET /configs` can no longer echo a
  level the process isn't running (unchanged-value commits — e.g. rules
  or subscription edits — leave a `RUST_LOG` override alone).
  An explicitly set `RUST_LOG` still takes precedence at startup as the
  operator override. Values are whitelisted to the accepted level names
  (the same set `PATCH` enforces) — a typo warns and keeps the current
  filter instead of reaching `EnvFilter`, where a bare word parses as a
  `target=TRACE` directive and would silence all logging.

## [0.22.0] - 2026-10-03

### Added

- **OpenWrt `.apk` packages** (issue #466) — releases now ship `meow` and
  `luci-app-meow` in the apk-tools v3 format used by OpenWrt 25.12+ (which
  dropped opkg), next to the existing `.ipk` files. Built by the new
  `openwrt/build-apk.sh` (`apk mkpkg`, same payload, config-file protection
  and service enable/disable scripts as the ipk) with a pinned static
  apk-tools from `openwrt/install-apk-tools.sh`. Versions use apk syntax
  (`X.Y.Z-r1`). Packages are unsigned: `apk add --allow-untrusted
  ./meow_<ver>-r1_<arch>.apk`. A new `openwrt-apk` CI job builds the apks and
  installs them into an OpenWrt 25.12 rootfs container.

- **`tun.auto-route: global` on macOS and Windows, and opt-in IPv6
  capture** (issue #375) — experimental; run with real routes on Linux, macOS
  and Windows (scope below). Global route mode was Linux-only because the
  outbound-socket interface binding that keeps meow's own dials out of the
  TUN only existed as `SO_BINDTODEVICE`. The binding now also uses
  `IP_BOUND_IF` / `IPV6_BOUND_IF` on macOS and `IP_UNICAST_IF` /
  `IPV6_UNICAST_IF` on Windows (the IPv4 option takes the interface index
  in network byte order, the IPv6 one in host order), both keyed by an
  interface index resolved when the binding is installed. The physical
  interface is auto-detected from the routing table on both — the
  unscoped `0.0.0.0/0` route on macOS, the lowest route + interface
  metric on Windows — skipping the TUN's own `/1` split routes exactly as
  the Linux detection does; on Windows `tun.outbound-interface` is the
  interface alias. Startup still fails closed when the binding cannot be
  installed, and any other platform is still rejected. On macOS and
  Windows, TCP dials to a loopback address skip the binding (an
  interface-scoped socket cannot reach `127.0.0.1` on macOS).
  New `tun.inet6-address` (mihomo's key; a CIDR string or a list whose
  first entry is used): under `auto-route: global` it gives the device an
  IPv6 address and adds `::/1` + `8000::/1`, so IPv6 traffic is captured
  too. **macOS installs a different route set**: `1.0.0.0/8`, `2.0.0.0/7`,
  `4.0.0.0/6`, `8.0.0.0/5`, `16.0.0.0/4`, `32.0.0.0/3`, `64.0.0.0/2` +
  `128.0.0.0/1` (and `100::/8` … `4000::/2` + `8000::/1`). A route keyed on
  the all-zero address (`0.0.0.0/1`, `::/1`) shadows the physical default
  in the scoped lookup an `IP_BOUND_IF` socket gets, so with the plain
  `/1` pair every dial meow made failed with `ENETUNREACH` (IPv4) / `No
  route to host` (IPv6) as soon as the routes went in — found on the
  first real run. `0.0.0.0/8` and `::/8` are therefore not captured on
  macOS. Without it nothing changes — the device stays IPv4-only and no
  IPv6 route is installed — and outside global mode it is ignored with a
  warning, as before. What was tested: the macOS binding against real
  sockets without root (bound sockets report the interface, and a
  loopback-scoped socket gets `ENETUNREACH` for a non-loopback
  destination), macOS interface detection against the live routing table,
  the userspace stack carrying IPv6 TCP and UDP flows with addresses
  intact, and a Windows cross-compile. The mode has since been run with
  real routes on all three platforms, IPv4 and IPv6 (#375):
  **Linux** in privileged containers (not a bare host) — startup and
  interface auto-detection, IP-literal / domain / UDP capture direct and
  through a SOCKS5 outbound, no packet of meow's own re-entering the
  device, SIGTERM and `kill -9` teardown, `PUT /configs` transitions and
  fail-closed startup; **macOS** 26.6 (arm64 VM, DIRECT outbound) —
  startup with auto-detected and explicit `outbound-interface`,
  IP-literal and fake-ip TCP, UDP, loopback dials, IPv6 TCP and UDP, no
  re-entry of meow's own dials into the `utun`, a global → global reload,
  and SIGTERM / `kill -9` teardown; **Windows** 11 arm64 (Wintun, one
  physical NIC, DIRECT outbound) — auto-detection and an explicit alias,
  the split `/1` routes, IP-literal and fake-ip TCP, UDP, meow's own
  dials leaving from the physical address, reload into and out of global
  scope, fail-closed on an unknown alias, and IPv6 address, routes and
  TCP + UDP flows. What was not: a bare Linux host, encrypted proxy
  outbounds under global mode, multi-interface hosts on macOS, and
  Windows default-route selection with more than one uplink. The Linux
  run also pinned down limits that are now documented: only
  default-routed traffic is captured, inbound connections from outside
  the local subnet break while the mode is on, and the stack answers
  ICMP echo for every address. See `docs/tun.md` → "Global route mode".

- **Rolling alpha prereleases** — every push to `main` now refreshes the
  `Prerelease-Alpha` GitHub prerelease (all release targets, sha256 files and
  OpenWrt `.ipk`s, named `meow-alpha-<sha7>-<target>.*`), like mihomo's
  `Prerelease-Alpha`. Alpha binaries report `<version>-alpha+<sha7>` from
  `meow -v`. The build/package matrix moved from `release.yml` into a reusable
  `build.yml` shared by both workflows; tagged-release output is unchanged
  (issue #565).

- **`RLIMIT_NOFILE` raise at startup** — on Unix, `meow` now raises its
  file-descriptor soft limit toward the hard limit (≤ 65536) before any
  listener or outbound socket is created, matching the precedent the
  systemd unit (`LimitNOFILE`), the OpenWrt procd script, and `meow-bench`
  already follow for their launch vectors. The macOS/launchd default of
  256 EMFILEs a proxy at ~120 concurrent proxied connections (two fds per conn:
  inbound + outbound) while the default `max-connections: 256` listener
  cap can never bind first; a denied, kernel-clamped, or hard-limited
  raise never aborts startup — it warns only when the effective limit
  stays below a comfortable floor.
  The generated launchd plist also gains
  `SoftResourceLimits.NumberOfFiles = 65536` for installs that (re)run
  `meow install` (issue #670).

- **Domain-carrying UDP dial targets through `dialer-proxy` chains** —
  `TcpDialer::dial_udp_conn` now takes a `UdpTarget` (`Addr` literal or
  `Name { host, port }`), letting a front proxy resolve the association
  destination with the same resolver view its TCP/control leg used. This
  closes a divergence where a chained UDP association could blackhole:
  the inner node resolved a domain (domain-named Shadowsocks server,
  wildcard or domain SOCKS5 `BND.ADDR`) locally while the front's
  TCP/control path resolved it independently — split-horizon DNS, GeoDNS,
  or multi-A/AAAA backends could land the two legs on different backends
  (issue #657, matching mihomo's `ListenPacket(ctx, network, metadata)`).

  Fronts that can carry a domain association bind it natively — VLESS,
  Trojan, mux bound flows (sing-mux/smux/h2mux), Hysteria2, AnyTLS UoT,
  Snell, and Shadowsocks/SOCKS5 chained arms stamp the domain on the wire
  (SOCKS5 `ATYP_DOMAIN` / snell host-length / uot domain family); a
  `direct` front resolves locally and connects. Fronts that cannot
  express a domain target (mux.cool per-datagram destinations, kcptun
  UoT) refuse `NotSupported`, and the caller falls back to a
  locally-resolved literal — the pre-#657 behavior, still fail-closed.
  For name-bound associations the wire-source filter relaxes to port-only
  since the front's resolution legitimately differs from the local one.

- **Snell v6 outbound** — `type: snell` accepts `version: 6` (or `v6`)
  with a `mode` matching the server's: `default` (traffic-shaped records),
  `unshaped`, or `unsafe-raw`. TCP, UDP-over-TCP and connection reuse are
  supported; v6 servers keep every connection reusable, so `reuse: true`
  pools up to 10 idle connections for 60 s and vets each with a liveness
  probe before handing it out. v6 datagrams can reach 64 KiB (v3–v5 stop
  at 16 KiB). `obfs-opts` is rejected for v6 (the server has no obfs),
  and `mode` is rejected on other versions. Interop is covered by a
  Docker e2e suite against the official v6 server in all three modes.

- **SOCKS5 UDP ASSOCIATE through `dialer-proxy` chains** — a socks5 node's
  relay datagrams now ride the front proxy's own `dial_udp` association to
  the server-advertised `BND.ADDR` relay endpoint (mihomo
  `proxyDialer.ListenPacket`), reusing the `dial_udp_conn`/`supports_udp`
  dialer plumbing from the Shadowsocks chain. The TCP control connection
  chains as before and keeps governing the association's lifetime; a
  `0.0.0.0` bound address is resolved before the front is dialed — to a
  literal when the server address is an IP, or delegated to the front as a
  domain target when it is a name (issue #657). Chained reads restore the
  connected-socket filter
  (foreign wire sources and malformed datagrams drop per-packet), writes
  verify frame size and atomicity, and a UDP-less front refuses at dial
  time with `NotSupported` — no raw-socket fallback.

- **Shadowsocks UDP relay through `dialer-proxy` chains** — an SS node's
  plain UDP association now rides the front proxy's own UDP relay
  (`dial_udp`) instead of being refused, matching mihomo's
  `proxyDialer.ListenPacket` and sing-box's `detour` semantics: the
  front's association is bound to the SS server's UDP endpoint while the
  per-packet destination stays encrypted inside the Shadowsocks payload.
  `TcpDialer` grows `dial_udp_conn` + a `supports_udp` capability query
  (depth-bounded against dynamic `node → group → node` cycles), which the
  SS adapter consults for both its `support_udp` advertisement and a
  fail-closed pre-flight — a UDP-less front errors at dial time rather
  than leaking the real source path, and never falls back to a raw
  socket. External SIP003 plugins keep owning their UDP leg (the local
  listener is never chain-routed), TCP-only plugins still refuse UDP,
  and mux / kcptun-UoT transports keep their precedence over native
  chained UDP.  (Advisory-flag semantics are unchanged: the node-level
  `udp:` toggle only gates `support_udp`, never `dial_udp` — same as the
  direct path.)

  Capability errors keep their class across the whole surface: a front's
  UDP refusal surfaces as `NotSupported` (exempt from dead-marking) through
  the chained arm, the kcptun endpoint arm, and an empty load-balance UDP
  pick (which previously reported `NoProxyAvailable` even when alive
  members existed).  SOCKS5 and Hysteria2 UDP fronts now drop malformed
  relay datagrams per-datagram instead of tearing down the association.

- **In-process `gost-plugin` for Shadowsocks** — `plugin: gost-plugin` now
  runs natively instead of spawning a SIP003 subprocess, matching mihomo's
  built-in: TCP → optional TLS (ALPN `http/1.1`, SNI from `host` or a `Host`
  header override) → WebSocket → optional smux v1 session (`mux` defaults
  to `true` upstream; one session per connection, stream close tears it
  down). The full option surface is supported — `mode` (required,
  `websocket`), `host` (default `bing.com`), `path`, `tls`, `mux`,
  `headers`, `skip-cert-verify`, `name-cert-verify`, `fingerprint`
  (SHA-256 certificate pin — `TlsConfig::cert_pin` replaces CA
  verification, matching upstream SSL pinning), `certificate`/`private-key`
  (mTLS; inline PEM or file path — file-sourced PEMs are re-stat per dial
  and hot-reloaded on change, poll-based parity with upstream's file
  watch), and `ech-opts.enable` + `ech-opts.config` (inline
  ECHConfigList, bounded to the u16 wire limit; DNS-queried ECH is not
  supported and errors clearly). `name-cert-verify` is wired through a new
  `TlsConfig::verify_name` — the certificate is verified against it while
  the wire SNI stays `host`. Nested `plugin-opts` maps now flatten
  correctly for all plugins (`headers` → repeated `header=K:V`, other maps
  → `key.sub=value`). `mux` requires the `mux` cargo feature; builds
  without it reject `mux=true` at parse time. (#533)

- **In-process `shadow-tls` for Shadowsocks** — `plugin: shadow-tls` now
  runs natively (mihomo `transport/sing-shadowtls` parity) instead of
  spawning a SIP003 subprocess. All three protocol versions are
  supported: v1 (TLS 1.2 cover handshake then plaintext), v2 (8-byte
  HMAC-SHA1 transcript tag on the first framed record), and v3
  (ClientHello `legacy_session_id` authentication + XOR-swizzled cover
  records with embedded rolling HMACs). Options mirror upstream:
  `host` (required cover SNI), `password`, `version` (required — 1, 2
  or 3; upstream has no default),
  `alpn` (default `h2,http/1.1` — YAML list values flatten),
  `skip-cert-verify`, `name-cert-verify` (`TlsConfig::verify_name`),
  `fingerprint` (SHA-256 certificate pin), `certificate`/`private-key`
  (mTLS, PEM or path), and the node-level `client-fingerprint` uTLS
  shaping. Two deliberate divergences from upstream, both forced by
  BoringSSL lacking uTLS's `SessionIDGenerator` hook: the v3 cover
  handshake always ends in an expected transcript-mismatch failure that
  is recovered from after the shim has verified a swizzled cover record
  (TLS 1.2 covers still run real certificate verification before the
  failure; TLS 1.3 covers cannot be cert-verified at all — the post-
  ServerHello flight is undecryptable under the diverged transcript, so
  `skip-cert-verify`/`fingerprint` have no effect there), and the cover
  session is torn down quietly rather than completed. (#533)

- **In-process `restls` for Shadowsocks** — `plugin: restls` now runs
  natively (mihomo `transport/restls` parity). Because restls commits its
  BLAKE3 authentication tag into the TLS `session_id` — part of the
  handshake transcript — no generic TLS stack can speak it; the client is
  implemented at the record level in `meow-transport` (the pattern
  established by `reality_tls`), driving real TLS 1.3 *and* TLS 1.2
  handshakes with full certificate-chain, hostname, CertificateVerify and
  optional SHA-256-pin verification. After the handshake the cover's
  first encrypted record is unmasked to detect a restls relay; a plain
  cover falls back to transparent TLS automatically. Data then travels in
  script-shaped tagged records with per-direction BLAKE3 MACs and rolling
  counters (`250?100<1,350~100<1,600~100,300~200,300~100` by default).
  Options mirror upstream: `host`, `password` and `version-hint`
  (`tls12`/`tls13`) are required, `restls-script`, `skip-cert-verify`,
  `name-cert-verify` and `fingerprint` (SHA-256 certificate pin) are
  supported; the upstream `force-tls12` test knob maps to the `tls12`
  path. UDP relay is unsupported, matching upstream. (#533)

- **In-process `jls` for Shadowsocks** — `plugin: jls` now runs natively
  (mihomo `transport/jls` / `metacubex/jls-tls` parity). jls authenticates
  inside a genuine TLS 1.3 handshake: `ClientHello.random` is replaced by
  a 16-byte seed sealed with AES-256-GCM under
  `SHA-256(password ‖ authData)` / nonce `SHA-256(username ‖ authData)`,
  where `authData` is the serialized hello with `random` zeroed, and the
  server answers with the same construction in `ServerHello.random`. No
  generic TLS stack can control those fields, so the client is driven at
  the record level on the shared TLS 1.3 machinery introduced for restls.
  When the server's random authenticates, certificate-chain and
  CertificateVerify checks are skipped exactly as upstream (the
  camouflage certificate is a throwaway); when it does not, the full
  checks run against `host` — an unauthenticated jls server relays to a
  real cover, so the handshake completes and is then rejected
  (`ErrJLSAuthFailed` parity). Post-handshake traffic is plain TLS
  application records — no tagging, masking, or script — with KeyUpdate
  rotation and `close_notify` handled. Options mirror upstream: `host`,
  `username` and `password` are required, `alpn` defaults to
  `h2,http/1.1`; there is no `skip-cert-verify` because jls's
  authentication *is* the certificate check. UDP relay is unsupported,
  matching upstream. (#533)

- **In-process `kcptun` for Shadowsocks** — `plugin: kcptun` now runs
  natively (kcptun/kcp-go wire parity). The transport lives in
  `meow-transport` as a poll-driven `KcpStream` (ARQ over UDP on the
  zonyitoo `kcp` core) plus the kcp-go-compatible crypt envelope
  (`none`/`xor`/`salsa20`/CFB ciphers/`aes-128-gcm`, PBKDF2-HMAC-SHA1
  KDF), Reed-Solomon FEC with peer auto-tuning, and optional snappy
  stream compression. `meow-proxy` adds the SIP003 option parser, a
  pooled session layer (round-robin `conn` KCP sessions with lazy
  `autoexpire` reuse expiry; `scavengettl` is parsed but is a no-op —
  client-side linger does not apply) over in-tree smux v1 with
  keepalive NOPs and `frameSize`/`smuxbuf`/`streambuf` sizing, and
  upstream-compatible UDP relay: UDP datagrams travel as
  UDP-over-TCP records (`sp.udp-over-tcp.arpa:0`, length-prefixed)
  through a pooled smux stream. The KCP socket goes through
  `dial_udp_endpoint`, so `dialer-proxy` chains tunnel the datagrams
  instead of leaking raw UDP. Options mirror upstream kcptun
  (`key`/`crypt`/`mode`/`conn`/`autoexpire`/`scavengettl`/`mtu`/
  `ratelimit`/`sndwnd`/`rcvwnd`/`datashard`/`parityshard`/`dscp`/
  `nocomp`/`nodelay`/`interval`/`resend`/`nc`/`sockbuf`/`smuxver`/
  `smuxbuf`/`streambuf`/`framesize`/`keepalive`/`acknodelay`), and only
  `smuxver=1` is supported, matching our smux layer. The KCP core is a
  vendored `kcp` crate reworked to `kcp-go` v5.6.72 retransmission/Input
  semantics (immediate flush on window slide or fast-retransmit, ACK
  clocking, `acknodelay`, linear RTO backoff, FEC-aware RTT/window
  filtering). The feature is in the `full` bundle and excluded from
  `minimal` (cipher/FEC/snappy dependency weight). One operational
  note: `KcpStream` progress is poll-driven — retransmits and
  dead-link detection advance while the stream is polled, which the
  smux session reader guarantees for pooled sessions. (#533)
- **Opt-in `strict: true` config mode** — by default an entry that fails
  to parse (a `proxies:` node, a `proxy-groups:` block, a `rules:` line,
  a `proxy-providers:`/`rule-providers:` definition, or a node inside a
  provider payload) is logged and skipped so one bad line cannot take
  down the whole config. `strict: true` promotes every such skip to a
  hard load-time error — plus group members/`use:` names that resolve to
  nothing, entries shadowing built-in adapter names, and malformed
  `dialer-proxy` values. Applies on startup and on `PUT /configs`
  rebuilds of those sections; `proxy-providers:` definitions whose
  identity changed are re-validated on rebuild while unchanged defs are
  reused, and their initial *fetch* stays deferred to commit time. It
  is opt-in because it
  rejects real-world mihomo subscriptions that mix in node types meow-rs
  does not support; provider *fetch* failures stay lenient (a transient
  download error starts the provider empty rather than failing the
  config). Also fixes a pre-existing hole where a dropped
  built-in-shadowing `proxies:` entry could still chain the built-in
  adapter via its `dialer-proxy` field. Public API signatures changed:
  `parse_rules_full`, `ProxyProvider::new`, `load_proxy_providers`, and
  `rule_provider::load_providers_prefetched`. (#533)
- **Benchmark coverage for proxied outbound and config-reload paths
  (#558).** `meow-bench` gains a proxied leg (`--proxy-config` +
  `--singbox-binary`): W1–W3 (throughput, latency, conn-rate) run through
  a real VLESS adapter into a spawned sing-box server, reported alongside
  the direct leg as `rust_proxied`/`go_proxied` and compared by
  `bench/compare.py`. A standalone config-reload workload
  (`--only reload`, `--reload-config`, `--api-port`, `--reloads`) holds
  steady echo load while alternating `PUT /configs` between the config
  and a generated variant whose probe rule flips to REJECT, then
  verifies through the datapath that each committed generation actually
  landed — a rejected reload, a 204 that never reached the listener, or
  a post-rate far below the pre-reload baseline all exit non-zero. The
  previously-unwired ADR-0011 footprint collectors are now
  runnable as `--only idle` (M-idle, N idle conns + RSS) and
  `--only steady` (M-steady). Harness hardening for conn-heavy runs:
  `RLIMIT_NOFILE` raised toward the hard limit (children inherit it),
  pre-flight port-squatter detection, and early-exit checks on every
  spawned process. `bench.sh` runs all new legs; `bench-daily.yml`
  installs sing-box, archives the per-leg artifacts, and runs the
  criterion micro-benches (`--bench`-pinned so the args reach only
  criterion harnesses). The default perf config now sets
  `max-connections: 0` so measurements aren't clipped by the 256-conn
  listener cap. The superseded `bench.yml` workflow and the unused
  `bench/results/` dir are removed.

- **Opt-in UDP TPROXY for TProxy listeners (#564, Linux/IPv4).** A named
  `listeners:` tproxy entry with `firewall: false` + `udp: true` serves a
  UDP TPROXY datagram path on the same port as the TCP REDIRECT path.
  meow installs no firewall or policy-routing state for UDP — the deployer
  owns the `prerouting` TPROXY rules and fwmark→local-table routing, and
  nothing external is removed on exit. Each inbound datagram's original
  destination is recovered from `IP_ORIGDSTADDR` ancillary data, routed
  through the normal rule engine (`dial_udp`), and replies leave with the
  original destination as source via a per-destination `IP_TRANSPARENT`
  socket. UDP port 53 follows routing rules — no implicit DNS hijack.
  Resource bounds: `max-connections` caps live flows (`0` = unlimited),
  `udp-timeout` (default 60s, `0` rejected) is the per-flow idle eviction,
  and per-flow datagram/byte queues plus a bounded reply-socket cache
  prevent unbounded FD/memory growth. `udp: true` with managed firewall
  or a non-IPv4 `listen` is a config error, and on a non-Linux platform
  the listener fails at startup — no silent TCP-only degrade; an omitted
  `udp` changes nothing (no extra socket, no extra privileges). The
  `GET /listeners` API discloses `firewall`, `udp`, and `udp-timeout` on
  tproxy entries, and `PUT /configs` now validates `listeners:` the same
  way startup does — an entry the boot parser would reject returns 400
  instead of persisting a config that hard-errors on next launch.

- **External firewall management for TProxy listeners (#563).** A named
  `listeners:` entry accepts `firewall: false`, which makes meow skip every
  nftables/pfctl interaction for that listener: no rules installed, probed,
  or removed, and the upstream proxy-IP bypass list is not collected. The
  data plane is unchanged — TCP `REDIRECT` connections are still accepted
  and the original destination recovered — while the deployer owns redirect
  rules, loop-prevention bypasses, and boot-ordering/fail-open semantics.
  The default stays `true` (managed), the `tproxy-port` shorthand always
  keeps managed mode, and a `firewall:` key on a non-tproxy listener parses
  with a warning. Managed-mode setup failures now hint at the opt-out in the
  error message. Documented in `docs/tproxy-gateway.md`,
  `docs/tproxy-macos.md`, and the website listeners/transparent-proxy
  guides.

- **Fetch-through-proxy for proxy-providers and subscriptions** (#625 item
  6). `proxy: <name>` on an HTTP `proxy-provider` — previously parsed,
  warned, and fetched direct — now routes the download through the named
  top-level proxy or group, resolved against the live route map at fetch
  time so the binding follows every `PUT /configs` rebuild (provider-sourced
  node names are not reachable, same as upstream). `proxy: DIRECT` or an
  absent field fetches directly — a deliberate divergence from upstream,
  whose absent field rule-routes the fetch through the tunnel; an
  unresolvable or whitespace-only name fails the fetch loudly rather than
  leaking a direct request past a chain the config declared. Providers
  whose `proxy:` name cannot resolve during the pre-publish startup load
  are flagged and get one deferred fetch after the initial route map is
  installed, matching upstream's resolve-per-request model. The same
  `proxy` key is now accepted on `subscriptions:` entries (meow-rs-specific
  feature) and on `POST /api/subscriptions`; it is resolved identically on
  the manual refresh endpoint and the background refresh loop. A named
  `proxy:` on a `file` provider warns and has no effect (there is no
  fetch to chain); whitespace-only values are rejected everywhere —
  provider build, `PUT /configs` validation, and `POST` — matching
  `dialer-proxy` posture.

### Changed

- **`Resolver::new_with_bootstrap_with_proxies` gained a trailing
  `skip_bootstrap: bool` parameter** (meow-dns is a published crate —
  API break for external callers). Pass `false` to keep the previous
  behavior; `new_with_bootstrap` is unchanged. (#716)

- **Snell AES-128-GCM runs on BoringSSL (#659).** The v3–v6 record
  ciphers moved off RustCrypto's `aes-gcm`, which the release profile's
  `opt-level = "z"` left at ~65 MB/s seal+open per core, onto BoringSSL's
  assembly AES-GCM (`boring::aead`, already linked for TLS). Single-core
  codec throughput rises ~9–19× (v6 `default` 57 → 523 MB/s, `unshaped`
  61 → 1100+ MB/s, v4 61 → 780+ MB/s); on a real v6 link, CPU per MB
  drops from ~16.5 ms to ~7 ms. No wire change.

- **VMess and VLESS encryption records run on BoringSSL (#659).** The
  VMess body and header ciphers (`aes-128-gcm`, `chacha20-poly1305`) and
  the VLESS `mlkem768x25519plus` record AEAD (AES-256-GCM /
  ChaCha20-Poly1305) had the same RustCrypto-under-`opt-level = "z"`
  ceiling (~60–70 MB/s seal+open per core); they now share Snell's
  BoringSSL record layer. Single-core codec throughput: VMess AES
  61 → 1262 MB/s, ChaCha 70 → 613 MB/s; VLESS encryption AES 62 → 1014
  MB/s, ChaCha 68 → 640 MB/s. Against a local Xray server, meow's CPU per
  relayed MB drops from ~30–34 ms to ~12–13 ms and a single stream goes
  from ~41–48 to ~68–72 MB/s. A VMess record now leaves in one write
  instead of two. No wire change; a new Docker e2e suite pins interop
  against Xray for both VMess ciphers and both VLESS-encryption modes.

- **TCP tracking without an external controller (#626).** Store only
  cancellation handles when `external-controller` is absent at startup,
  while preserving full API tracking by default for embedders. Headless
  registry keys follow the handle lifetime rather than a cumulative
  counter, avoiding exhaustion on 32-bit targets. `ConnectionGuard::id()`
  now returns `Option<Uuid>`: `Some(id)` for API-tracked connections and
  `None` for headless connections.

- **`AppState::config_mutation_lock` was removed** — the per-state mutex
  serialised only `swap_config_and_reconcile_tun`, whose every caller
  already holds the process-global `CONFIG_MUTATION` lane. The nested
  lock added no exclusion; the lane is now the sole serialisation of the
  read-old → write-new → TUN/DNS-reconcile sequence (issue #543).
  Embedders constructing `AppState` literals drop the field.
  `POST /api/config/save` now holds the lane too, so a save cannot
  snapshot mid-commit state (e.g. a `tun.enable` the runtime is about
  to roll back).

- **BoringSSL is now the only crypto library; rustls is gone from the runtime.**
  Two changes land together. First, every TLS handshake moved off rustls onto
  BoringSSL (`meow_transport::tls::TlsLayer`): proxy handshakes (Trojan, VLESS,
  VMess, HTTP/SOCKS5-over-TLS, SS plugins, ECH tunnel, AnyTLS), URL-test health
  probes, DoT/DoH upstreams, and every internal HTTP(S) fetch (`reqwest`
  removed; the in-tree client gained direct dialing through the host
  resolver/`SocketProtector` hooks, custom headers, and a Content-Length
  precheck). Second, the **Hysteria2 outbound was ported from quinn (rustls) to
  quiche**, Cloudflare's BoringSSL-native QUIC + HTTP/3 stack, using quiche's
  `boringssl-boring-crate` feature so it links the SAME vendored BoringSSL as
  the TLS layer. rustls, tokio-rustls, quinn, h3, h3-quinn, reqwest,
  and webpki-roots are no longer runtime dependencies; rustls remains only as a
  dev-dependency for the loopback TLS test servers.
  **Build change:** `boring`, `tokio-boring` and `boring-sys` move together
  through the workspace table (5.2 as of #572; quiche 0.30 accepts
  `boring >=4.19,<6`) so that quiche and meow-transport share one
  `links = "boringssl"` copy; `boring-sys` (cmake + a C++ compiler) is a hard
  build requirement on every target. The `boring-tls`/`ech` features are
  no-op aliases. The Hysteria2 quiche client is a single driver task that
  bridges quiche's synchronous state machine to the async `DuplexStream` (TCP)
  and `UdpSession` (UDP datagrams) with real QUIC-flow-control backpressure;
  Salamander obfs and port-hopping are applied on the driver's own UDP socket.
  Observable runtime differences: BoringSSL's default ClientHello replaces
  rustls' for proxies without `client-fingerprint`; TLS session resumption is
  per BoringSSL `SSL_CTX` (64-entry cache); the QUIC ClientHello is now quiche's.

- **boring/tokio-boring 4.22 → 5.2 and quiche 0.29 → 0.30.** quiche 0.30
  accepts `boring >=4.19,<6`, which unblocks the 5.x line the workspace had
  been waiting on. One observable difference, from the newer vendored
  BoringSSL: the *default* ClientHello — every handshake without a
  `client-fingerprint`, including DoT/DoH and the Hysteria2 QUIC handshake —
  now advertises a post-quantum key share (`X25519MLKEM768`), which makes it
  about 1.2 KiB larger and can split the QUIC Initial across two packets
  (verified against Hysteria 2.9.2). Named fingerprint profiles pin their
  curve list explicitly, so their ClientHello and the JA3 pins in
  `boring_tls_test` are unchanged. The 4.x-era `TolerantFlushStream` flush
  workaround is removed (see the #569 entry under Fixed). (#572)

- **lru 0.16 → 0.18.4.** Clears RUSTSEC-2026-0253 (`LruCache::pop()` not
  panic-safe, fixed in 0.18.2). Not reachable here — the release profile is
  `panic = "abort"` and the DNS cache / fake-IP keys (`Arc<str>`, `SmolStr`,
  `IpAddr`) have no panicking `Drop` — so no behaviour change; the lock loses
  its last `hashbrown` 0.16 copy (lru now shares the existing 0.17).

- **`ipv6` is now effective end-to-end and keeps the `false` default.** The
  `ipv6` flag previously only gated a handful of code paths — the resolver
  queried A and AAAA regardless — so the documented `false` default and
  `GET /configs` disagreed with the actual runtime behaviour. The flag now
  drives the whole resolution pipeline: with `ipv6: false` (the default,
  matching mihomo/Clash) AAAA lookups are skipped and the resolver answers
  IPv4-only; with `ipv6: true` dual-stack domains are queried for both A and
  AAAA (concurrently, with IPv4 tried first as a connection fallback) and
  `DirectAdapter` can fall back to IPv6 when IPv4 connectivity fails. The
  default literal is now centralized in `meow_config::effective_ipv6`
  (previously scattered across six `unwrap_or(...)` sites), and the parser,
  `GET /configs`, and `website/guide/configuration.md` all agree on `false`.
  **Operators who relied on the old always-dual-stack behaviour of an
  omitted `ipv6` key must now set `ipv6: true` explicitly.**

- DNS dual-stack resolution (`resolve_ips` / `lookup_ip_with_ipv6_inner`) now
  queries A and AAAA **concurrently** when IPv6 is enabled, collecting both
  address families with IPv4 ordered first. `DirectAdapter::dial_tcp` iterates
  the full address list, so an IPv4 connect failure no longer discards the IPv6
  candidate — IPv6 remains a connection fallback.

- **CI and local builds share a pinned toolchain.** `rust-toolchain.toml`
  pins channel 1.98.1 (with `rustfmt`/`clippy`), so every cargo invocation
  in the checkout — CI steps and local runs alike — resolves the same
  rustc/clippy/rustfmt; a floating `@stable` can no longer fail CI on lints
  that do not exist yet locally. Jobs needing a different toolchain opt out
  explicitly — MSRV via a directory `rustup override` (it stays on
  `rust-version`), the drift canary via `RUSTUP_TOOLCHAIN` — and
  cross-target / llvm-tools jobs now attach components to the pinned
  channel. A weekly
  `toolchain-drift` workflow runs the lint gate on floating `stable` as an
  early-warning canary for the next pin bump. (#533)

- **The `subscriptions:` config key is documented.** The guide now covers
  its apply semantics, the config write-back on every successful refresh,
  the `-t`-doesn't-fetch boundary, and a providers.md contrast note
  against `use:` provider pools. The proxy-provider `interval` field is
  also corrected: no scheduled refresh exists for proxy providers. (#533)
  The apply semantics described there changed again in this release —
  wholesale-replace became contribution merge; see the #640 fix below.

### Fixed

- **XTLS Vision: a padded-mode FIN is no longer misreported as a relay
  error.** Vision has no end-of-stream frame — a peer that is done simply
  closes the transport, possibly while the downlink is still padded — and
  upstream implementations (Xray, mihomo) surface that as `io.EOF`.
  meow-rs used to promote every such close to `UnexpectedEof`, which both
  flooded debug logs with `relay error: vision: EOF while reading padding
  header` for ordinary server-side closes and, more importantly, made the
  TCP relay take its error path: no `poll_shutdown` on the surviving
  direction and no graceful-close linger, so the inbound socket could be
  dropped with undrained bytes and reset the client. Padded-mode EOFs —
  frame boundary, mid-header, mid-content, mid-padding, or before the
  first frame — now read as clean EOF. Mid-frame EOFs still emit a
  `debug!` note so real truncations stay observable.

- **anytls vendored session: fix a tracing span leak.** `recv_loop` held
  an `Entered` guard across every `.await` (including the long-parked
  socket read), so `anytls.session.recv` stayed on the worker thread's
  current-span stack and unrelated connections' log lines were stamped
  with it. The guard is gone; the spawn site now `.instrument()`s the
  task instead, matching the server side. The same `enter()`-across-await
  leak is removed from `handle_connection`'s `anytls.handshake` (folded
  into the surrounding `anytls.connection` span, which now carries the
  `tls_version`/`cipher_suite` fields), the per-stream `anytls.udp.proxy`
  guard in `handle_udp_over_tcp`, and `SessionPool::cleanup_expired`.

- **`meow -t` no longer performs real DNS bootstrap lookups** (issue
  #716). A `dns:` config with hostname-bearing upstreams
  (`nameserver: [udp://name]`, `tls://`/`https://`, hostname
  `nameserver-policy` or `proxy-server-nameserver` entries) used to send
  sequential ~3s-timeout queries during "offline" validation — network
  I/O in a mode meant to be offline, and a wrong verdict on isolated
  hosts where a structurally valid config failed `CannotResolve`. The
  lookups are now deferred: every structural check still runs, and
  hostname upstreams build against a placeholder address that `-t`
  exits without querying.

- **`--config-string` runs no longer treat `-f` as a backing file**
  (issue #717). The backing path is now optional end-to-end:
  `POST /api/config/save` returns 400 instead of writing a phantom
  `./config.yaml`; subscription add/refresh/delete and the background
  refresh loop still apply in memory but skip the disk write
  (`"persisted": false` in add/refresh responses, a `warn!` in logs);
  runtime rebuilds — including geodata-triggered ones — and DNS
  reconciliation use the same `cache_dir: None` strictness startup had
  instead of resolving provider paths against a file that never existed
  (and `store-fake-ip` persists under the resolved home rather than the
  launch directory); and `meow install --config-string` now fails fast —
  a service unit must point at a real `-f` file — instead of silently
  installing a unit that resurrects a different config. Embedders:
  `ApiServer::new`, `subscription_refresh::run_loop`,
  `geodata_fetch::run_on_startup`/`auto_update_loop`,
  `routes::reconcile_dns_config`, and `AppState::config_path` now take
  `Option` backing paths.

- **A TUN restart no longer races its own old device** (found verifying
  issue #375 on Linux). A reload that restarts the TUN listener waits for
  the old lwIP core to finish before building the successor, but each
  packet pump released its half of the stack *before* its handle on the
  device, so the core could report done while the old device was still
  deleting its routes. The new listener's device create then hit `EBUSY`
  on the configured name, waited 500 ms and came up as `meow-tun-1` — 6 of
  the 10 `auto-route: global` restarts whose old listener had four `/1`
  routes to remove. The pumps now release the device first (0 of 30
  restarts afterwards). The startup warning
  `lwip::util: Unsupported IP address type`, logged on every TUN start for
  the stack's own wildcard UDP socket, is gone too.

- **`meow -t --config-string` now validates the string, not the file**
  (issue #711). The `-t` path used to always load `-f`, so a broken
  `--config-string` passed as long as the file was valid — and a valid
  string failed when the file was missing. Both paths share the same
  source selection, including the `--config-string:` error context, and
  a leading UTF-8 BOM in the decoded payload is now stripped — the same
  tolerance `load_raw_config` applies to `-f` files (libyaml otherwise
  fails with a misleading "more than one document").

- **`meow -t` and startup now reject inbounds the binary did not
  compile.** A `listeners:` entry such as `type: shadowsocks` without
  the opt-in `listener-shadowsocks` feature used to pass
  "Configuration test passed" and only `warn!`-and-skip at startup —
  the declared port silently never listened (the shorthand
  `mixed-port:`/`port:`/`socks-port:`/`tproxy-port:` fields fold
  into the same list and are covered identically, as is
  `tun.enable: true` on a build without `listener-tun`). Unknown type
  names were already fatal at parse; a known-but-uncompiled inbound is
  the same severity, so `-t` and normal startup now hard-error naming
  the listener and the required feature, and the `PUT /configs`
  persistence gate applies the same listener check so an unservable
  `listeners:` section cannot wedge the next boot.

- **Process lookup test flake fixed on both cache-bearing and
  cache-free paths.** On macOS, `pbi_nfiles` is only a snapshot:
  `PROC_PIDLISTFDS` silently truncates the fd list to the buffer a
  parallel `cargo test` run could outgrow, dropping the just-bound
  socket from the scan — the dependent-crate `meow-tunnel` tests
  ("passes alone, fails in a full run") rode that cliff. The fetch now
  retries with doubled capacity until the kernel reports headroom.
  The same class exists on Linux for dependent test binaries (they
  build `meow-common` without `cfg(test)`, so the 100 ms
  `/proc/net` TTL snapshot is live); the new
  `meow_common::disable_socket_table_cache()` hook forces a fresh
  parse and the affected tests call it.

- **`instant` dropped from the dependency tree** (issue #651,
  RUSTSEC-2024-0384). `reed-solomon-erasure`'s default `std` feature
  only contributed `parking_lot 0.11` — and transitively `instant` —
  for an internal decode-matrix cache mutex that is never contended
  (per-session codec); `default-features = false` keeps the identical
  API on the `spin::Mutex` fallback. Also removes `parking_lot 0.11`,
  `parking_lot_core 0.8`, `redox_syscall 0.2`, and `bitflags 1.3`.

- **REALITY honours `client-fingerprint`** — the REALITY ClientHello was a
  fixed minimal shape (one cipher suite, nine extensions, no GREASE, no
  padding) whatever `client-fingerprint` said, which made the handshake a
  reliable "not a browser" signal and defeated the transport's cover. It is
  now encoded from the selected uTLS profile — `chrome` (Chrome 120, with
  per-connection extension shuffling, GREASE, ALPS and ECH GREASE),
  `firefox`, `safari`, `ios`, `edge`, or `random` — matching the versions
  the plain-TLS backend already parrots. REALITY is TLS 1.3-only, so
  `android` and unknown names use `chrome` with a warning. Because a
  browser hello offers all three TLS 1.3 suites, the REALITY record layer
  now also completes `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256` (previously only AES-128-GCM), and a
  server that selects a key-share group other than X25519 fails the
  handshake loudly. Also fixed: a server flight that packs several
  handshake messages into one TLS record stalled the handshake until the
  10 s timeout (issue #708).

- **Bracketed IPv6 `server:` fields now work end-to-end** (issue #701).
  `server: "[::1]"` used to delegate the dial as the literal string
  `"[::1]"` — an unresolvable "domain" — so both the direct and the
  `dialer-proxy`-chained TCP legs failed with a DNS error. The
  `metadata_ip_literal` fold (bare parse → strip brackets → parse) is
  now applied in `resolve_addrs` (every `connect_tcp_host` dial),
  `inner_dial_metadata` (the chained front-hop encodes the typed IP
  instead of a bogus domain), and `DirectAdapter::resolve_targets`
  (covers wire-derived bracketed forms like a SOCKS5 domain
  `BND.ADDR`); `relay`'s bespoke bracket strip converged onto the same
  canonical fold, and a hand-constructed `UdpTarget::Name` carrying a
  bracketed literal is folded at the `dial_udp_conn` boundary too (the
  enum fields are public). The proxied internal-fetch path
  (`proxy-providers`/subscription/geodata URLs behind `proxy:`) folds
  the URL host the same way — it bypasses `pre_handle_metadata`
  entirely. Two sibling leaks are closed too: inbound metadata
  carrying both `dst_ip` and a bracketed `host` (HTTP `CONNECT
  [::1]:443`) no longer reaches host-first encoders as a domain —
  `pre_handle_metadata` clears the literal regardless of `dst_ip`
  (which also lets the snooping `reverse_lookup` backfill a learned
  name for a literal-only dial, matching upstream DNSMapping
  semantics) — and
  a bracketed literal propagated as the default TLS SNI / verification
  name is unbracketed in the boring backend, so SNI is correctly omitted
  (RFC 6066 §3) and the certificate is matched against the `iPAddress`
  SAN instead of a doomed DNS-name compare. `verify_name`
  (`name-cert-verify`) gets the same fold; a bracketed non-IP string
  stays verbatim.

- **Windows SCM status polling now scales with the service-advertised
  `wait_hint`** (issue #641). `meow install`/`uninstall` polled service
  status at a fixed 250 ms regardless of the SCM wait hint the pending
  operation advertised; polls now run at
  `wait_hint / 10` clamped to `[10 ms, 250 ms]` — quicker transitions
  get quicker observation, and a zero/absent hint cannot hot-spin.

- **Test-side fixed settles replaced by deterministic waits** (issue
  #641): `mixed_dispatch.rs` polls the port instead of a 20 ms
  bind-settle; `filestore_task_leak_test.rs` polls
  `num_alive_tasks` (stable-baseline + reaped) instead of 20/200 ms
  settles; `fakeip.rs`'s `file_store_roundtrip` polls the snapshot
  file contents instead of a 1.5 s debounce wait; and the
  `subscription_refresh_test` lane-queueing bet is replaced by a marker
  subscription ordered after the gated one — the sequential pass makes
  its commit reachable only after the deleted entry's in-lane recheck
  has run.

- **Subscription apply is now a contribution merge, not a wholesale
  replace** (issue #640). `POST /api/subscriptions`, manual refresh, and
  interval refresh used to overwrite `proxies:`/`proxy-groups:`/`rules:`
  with whatever the payload contained — a proxies-only subscription (the
  common shape) emptied the hand-written rule table and deleted local
  helper proxies, and the auto-save persisted the loss. Each entry now
  tracks the names/rule-strings it contributed (`applied-*` fields on the
  written-back entry): remote proxies/groups merge by name next to local
  entries, remote rules prepend ahead of the local table so its routing
  still works beside a local `MATCH,` tail, and entries the remote
  stopped shipping are removed on the next apply — upstream deletions
  still propagate. Sibling subscriptions coexist instead of clobbering
  each other, and `DELETE` removes only the subscription's recorded
  contribution. Follow-ups from review: `proxies:` entries without a
  string `name` are now dropped at parse (they could never be tracked or
  removed and accumulated on every refresh); duplicate `subscriptions:`
  names are rejected at rebuild (they would split contribution
  bookkeeping); a remote node/group shadowing a genuinely-local name
  logs a warning; `PUT /configs` carries `applied-*` tracking forward
  for kept name+URL entries so a PUT cannot orphan tracking (and clears
  document-supplied claims on new/URL-changed entries — tracking is
  authoritative, never document-trusted); rule/group CRUD endpoints and
  `PUT` reconcile `applied-*` claims against physical presence so a
  deleted-then-recreated user entry cannot be eaten by a stale claim;
  duplicate `subscriptions:` names are rejected even under `?force=true`
  (a committed dup would corrupt bookkeeping and fail the next boot);
  `POST` rejects empty subscription names (an unnamed entry is
  unaddressable); and `GET /api/subscriptions` counts now report each
  entry's own contribution rather than merged section totals.

- **VMess `support_udp()` no longer over-advertises** (issue #662). With
  `udp: true` configured but no UDP-capable mux session, the adapter
  claimed UDP support while `dial_udp` always failed closed — routing
  could pick the node for UDP traffic that then errored per packet.
  Capability now reports only what is implemented: a mux session that
  actually carries UDP. When plain VMess UDP relay lands the `udp:` flag
  becomes a real capability source again; until then `dial_udp`'s
  refusal names the configured flag so the misconfiguration is visible.

- **`UdpTarget::named()` unwraps bracketed IPv6 literals** (issue #665).
  `[::1]` / `[fe80::1]` — the display form produced by every `host:port`
  join — failed the direct `IpAddr` parse and were delegated to the
  front's resolver as a bogus domain name. Fully bracketed literals now
  unwrap before parsing and collapse to `UdpTarget::Addr` like their
  bare forms; mismatched or empty brackets still pass through as names.

- **Documented the wildcard-BND family-hint gap** (issue #666). A SOCKS5
  UDP ASSOCIATE reply with a wildcard `BND.ADDR` records its address
  family for local resolution, but a `dialer-proxy` front that resolves
  the delegated name may pick the other family. The hint cannot cross a
  wire-carrying front (no protocol field for it) and the only honoring
  consumer — a locally-resolving front — is documented in
  `RelayAddr::Server` as a known semantic gap; the local-resolution
  fallback already re-applies the family preference.

- **Server-first protocols work over the TUN inbound** (issue #695). The
  TUN accept path waited up to 15 s for the client's first payload before
  dialing upstream, and reset the flow when none came. Protocols where
  the server speaks first — SMTP, POP3, IMAP, FTP, MySQL, VNC, SSH
  banners — never sent one, so they hung for 15 s and were reset while
  the same domain worked through the mixed/SOCKS inbound. The wait is now
  a 200 ms sniff window (mihomo's pre-dial peek): a silent flow is dialed
  with an empty prefix and gets its banner right after, a client-first
  flow still carries its first bytes as the prefix, and a connection that
  closes or resets inside the window is still dropped before it is
  matched, counted or dialed. A `max-connections` slot is taken once a
  flow leaves the window.

- **Server-first protocols work through Shadowsocks outbounds** (#695
  follow-up). The SS codec only sends its request header (salt + target
  address) together with the client's first bytes, and meow's relay
  never writes an empty buffer. A client waiting for a banner — SMTP,
  POP3, IMAP, FTP, MySQL, VNC — and an SS server waiting for the
  address therefore deadlocked, from every inbound. The outbound now
  sends the header on its own once the client has stayed silent for
  200 ms after the dial (mihomo's peek window; sslocal waits 500 ms). A
  client that writes first still gets the header coalesced with its
  first bytes. Covers every SS plugin transport and relay-chain last
  hops.

- **TUN: dropping a finished connection can no longer close an
  unrelated one** (issue #695). When meow closed its side first and the
  client then sent its FIN, the connection's lwIP pcb entered TIME_WAIT,
  and lwIP frees TIME_WAIT pcbs without notifying the netstack core
  (when the pcb pool runs dry, or after 2×MSL). The core kept the stale
  pointer, so dropping the stream later ran `tcp_close` on memory lwIP
  had already reassigned to a new connection: that live connection got
  a FIN/RST, plus a use-after-free. The core now detaches its callbacks
  and hands the pcb to lwIP as soon as both directions are closed;
  data received before the client's FIN still reaches the reader.

- **macOS TUN `dns-hijack` restores system DNS on exit** (issue #695).
  The macOS `DnsGuard` matched `networksetup -getdnsservers` against
  "There aren't any DNS Servers set on this device.", but networksetup
  names the service ("…set on Ethernet."), so a DHCP-configured service
  backed up that sentence as its server list. Restoring it failed
  (`-setdnsservers` rejects it, exit 4) and the exit status was never
  checked, so the first clean exit silently left system DNS on the
  dead fake-IP gateway — a full DNS outage. The backup is now exactly
  the lines that parse as IP addresses (none ⇒ restore `Empty`), every
  `networksetup` call checks its exit status and logs the diagnostic
  it prints, a service whose DNS can't be read is left untouched
  instead of hijacked with no restore entry, and a failed restore
  warns instead of reporting success. On Windows, a failed registry
  backup script now aborts the guard instead of yielding an empty
  backup whose drop-time DHCP reset discarded static DNS.
- **Resolver no longer erases upstream errno into "host unresolvable"**
  (issue #682). `Resolver::resolve_ips`/`resolve_ip` returned `Option`,
  so an `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` raised inside a nameserver
  exchange (DNS-via-proxy `dial_tcp`, socket bind, send/recv) flattened
  to `None` — callers reported a generic DNS failure and proxy groups
  dead-marked healthy members under local resource pressure. Both APIs
  now return `io::Result<Option<…>>`: `Ok(Some(_))` is a dialable
  answer, `Ok(None)` is a *definitive* negative (NXDOMAIN/NODATA or a
  full policy miss), and `Err` carries the original `io::Error` —
  `raw_os_error` included — through `lookup_set` (single-family
  transport errors propagate verbatim, and the dual-stack merge now
  surfaces the sibling's `Err` when no usable answer exists instead of
  dropping it), `query_pool_set` (errno-bearing failures outrank
  context-only ones), the single-flight broadcast (subscribers receive
  the same `ClientError` via `Arc`, and a dead publisher's subscriber
  takes over the flight rather than fabricating a miss), and the
  host-resolver hook into `resolve_host_all` callers. Verdicts still
  outrank errors: a positive answer or a name-authoritative NXDOMAIN
  always wins over a sibling transport failure.

- **`tun.auto-route: global` no longer loops meow's own traffic back
  into the TUN** (issue #695). Two holes let outbound sockets escape the
  `SO_BINDTODEVICE` outbound-interface binding. First, Hysteria2 bound
  its QUIC socket with a raw `UdpSocket::bind`, so every Initial took
  the split default routes back into the device and the dial timed out.
  It now goes through `meow_common::bind_udp`. Second, the binding was
  only installed when the TUN listener started, which is after the
  config build's provider/geodata fetches, the startup geodata download,
  health checks and DNS. A session one of those opened (QUIC, mux,
  pooled DNS TCP) stayed unbound and looped once the routes went in. The
  binding is now installed right after the config is parsed, before the
  first dial, and handed to the TUN listener. The listener still gives
  it up on teardown or a failed start. Startup without TUN or in
  fake-ip scope is unchanged. A new `crate_invariants_test` guard (F5)
  fails on any raw socket creation outside meow_common's chokepoints
  unless it is allowlisted with a reason.

- **Config reloads into `tun.auto-route: global` bind before their first
  dial too** (issue #695). The early binding above only covered startup.
  A `PUT /configs` switching to global scope still installed it inside the
  TUN listener, after the swap had already restarted health checks, so
  their QUIC/TCP sockets stayed unbound and looped once the routes went
  in. A global → global restart (e.g. an `mtu` change) was worse: the old
  listener's teardown cleared the binding, and every dial in the
  stop → spawn gap looped for life. Config mutations now pre-install the
  candidate's binding under the config-mutation lane before any network
  I/O — `PUT /configs` takes the lane ahead of its ECH pre-resolve for
  this — and hand it to the (re)spawned listener. The registry behind it
  is now owner-aware: installs stack, dropping the newest owner restores
  the newest still-live one (a rejected PUT or failed spawn puts the
  running listener's binding back), and dropping a superseded owner is a
  no-op (the old listener's teardown cannot clear its successor's). The
  interface auto-detection also skips the TUN's own `0.0.0.0/1` route,
  which the kernel lists before the real default and the pre-install now
  sees while the old listener is up. Non-global configs are unchanged.
  In a privileged container, off → global looped 5 → 0 hy2 frames and
  eight global → global restarts under a DIRECT dial storm looped
  1753–2378 → 0 frames.

- **Sessions opened before a reload into global route scope are flushed
  instead of looping** (issue #695). The pre-install above binds what a
  reload dials, but a socket opened earlier — unbound while TUN was off,
  or bound to another `outbound-interface` — stays that way: a SOCKS5 UDP
  flow or a provider member's cached Hysteria2 QUIC connection kept
  sending into `meow-tun` after `PUT /configs` switched to global. When
  the reload's binding changed the interface in effect, the (re)spawned
  listener now triggers one flush: tracked TCP (if the routing publish
  did not already close it), every tunnel and listener UDP session,
  pooled upstream DNS connections, and the cached mux / smux / yamux /
  h2mux, Hysteria2, AnyTLS, Snell and kcptun sessions of every adapter
  reachable from the route table or a proxy provider. Pools take a
  generation, so a session dialled across the flush is closed rather than
  cached. In a privileged container the pre-existing sessions looped
  204–218 hy2 QUIC and 59–60 SOCKS5-UDP frames in 12 s; now 0.

- **Dead-marking a nested proxy-group member is no longer a dead write**
  (issue #681). `DialFailureTracker` escalation and probe sweeps record
  health on `member.health()`, but `Selector`/`Fallback`/`UrlTest`/
  `LoadBalance` groups derived `alive()`/`alive_for_url()` purely by
  delegating to their current pick — the mark landed on the member's own
  `ProxyHealth` bit, which nothing read. A `fallback: [selector-a, …]`
  arm whose selected leaf failed escalated the dead-mark, observed
  nothing, and re-picked the broken member forever. Each group's
  liveness now ANDs its own health bit with the delegated member check:
  escalation/probe writes are observable, and a dead leaf still
  propagates through a selector unchanged.

- **Transport layers no longer flatten io-bearing handshake/stream
  errors into strings** (issue #680, follow-up to #663/#668). After
  `connect()` succeeds, `EMFILE`-class errors can't recur mid-handshake,
  but `ENOBUFS`/`ENOMEM` still can — and those reached
  `DialFailureTracker` stringified, falsely dead-marking healthy group
  members under local buffer/memory pressure. tungstenite `Error::Io`,
  `h2::Error` io payloads (h2/grpc/xhttp transports and h2mux session
  setup), boring handshake `as_io_error()` (including the shadow-tls v3
  cover-handshake verdict), and `TransportError::Io` re-wraps
  (`reality_tls`) now surface the original `io::Error` instead of a
  string — the raw errno where the upstream layer keeps it (h2 itself
  reduces post-handshake io errors to `ErrorKind` only).

- **`meow install` no longer writes a broken systemd unit when a path
  contains spaces, quotes, backslashes, `%`, or `$`** (issue #689).
  `generate_systemd_unit()` interpolated the binary, config, and working
  directory paths verbatim into `ExecStart=`/`WorkingDirectory=`/
  `ReadWritePaths=`, so a space split the argv, a `%h`-style sequence
  was specifier-expanded at runtime, a `${...}` was env-expanded, and a
  literal `\n` injected extra unit lines. Each path is now emitted per
  its directive's grammar: `ExecStart=` words are double-quoted — the
  program path keeps `$` verbatim (`command->path` is never
  env-expanded) while the `-f` argument gets `\"`, `\\`, `%%`, `$$`,
  and `\n`/`\r`/`\t` C-escapes;
  `ReadWritePaths=` entries are quoted (systemd unquotes them without
  C-escapes, so all C0 is rejected); and `WorkingDirectory=` is emitted
  raw — systemd never unquotes it, so only `%%` is escaped while
  unrepresentable characters, a trailing `\`, `#`/`;`, a bind-pair
  `:` in the dir, and non-absolute or `..`-containing paths are all
  rejected with a clear error before any file is written.

- **The macOS install guide no longer prefixes `meow install` with
  `sudo`** (issue #678). The launchd agent installs into the calling
  user's `gui/<uid>` domain and `~/Library` directories; under sudo it
  wrote root-owned files into the user's `~/Library` (or `/var/root`
  under `sudo -i`/`-H`) and tried to bootstrap `gui/0`, which has no
  GUI session. The snippet now runs `./meow install` as the user and
  the section preamble explains the per-OS elevation split (Linux
  systemd keeps `sudo`; Windows keeps an elevated shell). `meow
  install` on macOS also refuses to run with euid 0, and `meow
  uninstall`/`meow status` refuse a sudo that would operate on the
  wrong user's files or domain (`sudo -H meow uninstall` still clears
  `/var/root` debris left by an older `sudo -i`/`-H` install;
  root-owned debris inside your own `~/Library` needs `sudo rm`).

- **`meow install` no longer writes a malformed launchd plist when a
  path contains XML characters** (issue #677). The plist interpolated
  the binary, config, working-directory, and log paths verbatim, so a
  `$HOME` like `/Users/a&b` produced a file `launchctl bootstrap`
  rejects. The plist is now generated by `generate_launchd_plist()` with
  every `<string>` value entity-escaped; a path containing characters
  XML cannot represent at all (control characters, `\r`, U+FFFE/FFFF)
  is refused with a clear error instead of writing a broken file. The
  generator gains substring tests alongside the existing systemd unit
  tests, and the validation runs before any filesystem mutation.

- **XTLS Vision over plain TLS works with TLS 1.3 destinations**
  (#495 item 5). Only the REALITY stream could switch to the raw socket
  for Vision's DIRECT mode, so with `tls: true` (no REALITY) every
  connection to a TLS 1.3 site (most of HTTPS) failed on its first app
  data. The BoringSSL TLS stream now switches too, draining any plaintext
  it already decrypted first; a transport that cannot switch now sends
  END instead of DIRECT. `flow: xtls-rprx-vision` with a
  `ws`/`grpc`/`h2`/`httpupgrade`/`xhttp` network is now a config error
  (Xray rejects it too; it used to load, then fail on TLS 1.3 sites), unless VLESS
  `encryption` is set. Docker e2e runs a TLS 1.3 session with 1 MiB each
  way through Vision + TLS against Xray-core.

- **Relay groups no longer send UDP out of the first hop.** A relay's UDP
  went through hop 0 whenever every member supported UDP, so
  `relay: [DIRECT, ss-b]` sent UDP straight from the host while its TCP
  exited at `ss-b`, and `[ss-a, ss-b]` sent UDP out of `ss-a`. UDP now
  leaves from the chain's exit, as in mihomo's relay: DIRECT hops are
  dropped, an all-DIRECT chain sends UDP directly, and a chain with one
  proxy hop sends it from that hop (subject to its own `udp` support).
  meow cannot chain UDP through several proxy hops yet, so such a chain
  now reports no UDP support and its `dial_udp` fails with
  `UdpNotSupported` before any hop runs; UDP rules targeting it are
  skipped, as for any outbound without UDP. Use `dialer-proxy` on the exit
  node for chained UDP (#495 item 6).

- **A dropped deferred WebSocket upgrade no longer pins its fd**
  (issue #669). With `ws-opts.max-early-data > 0` the upgrade handshake
  ran in a spawned task that owned the inner TCP stream, and dropping the
  caller's stream only dropped a oneshot receiver — the task kept
  waiting on the peer's upgrade reply, so a peer that accepted TCP but
  never answered held the fd open indefinitely. The task now carries a
  10-second handshake timeout and is aborted the moment the stream is
  dropped, releasing the fd in both cases; the eager
  `max-early-data = 0` path gets the same 10-second bound. The gRPC
  transport's conn driver gains the same drop-bounded shutdown so a
  wedged closing flush cannot pin its fd either.

- **AnyTLS no longer logs one `info` line per proxied stream** (#495
  item 13). The client session logged `Stream N SYNACK received
  (success)` at `info` for every stream it opened, so a busy AnyTLS proxy
  wrote a line per connection under the default `info` filter. It is now
  `debug`, as are the peer's in-flight data frames that arrive after a
  local close (a `warn` per late frame) and the vendored server's
  per-stream `Destination` / `Successfully connected` lines. Refused
  streams, unexpected frames and session failures keep their levels.

- **sing-mux `padding: true` now produces a session the server can
  parse** (#495 item 11). meow sent the version-1 request header with the
  padding flag but then ran smux / yamux / h2mux over the raw connection,
  while sing-mux wraps both ends in its padding layer after that header.
  The server read our first smux / yamux / HTTP/2 bytes as a padding
  header, and its padded replies reached our session as garbage. A
  `padding: true` sing-box inbound also rejects clients that do not pad.
  The session now runs over a `PaddingConn` that matches sing-mux's
  `paddingConn`: the first 16 writes each way are framed as
  `[len u16][padding_len u16][data][256..=767 padding bytes]`, and later
  traffic passes through unframed. `padding: true` with
  `protocol: muxcool` is now a config error, because Mux.Cool has no
  padding and the node would go out unpadded. The sing-box e2e suite runs
  padded smux, yamux and h2mux sessions against a `multiplex.padding: true`
  inbound.

- **Snell v4/v5 `reuse` keeps one connection for every session.** The
  reuse pool dropped a connection after its second session, on the belief
  that the v5 server closes it there. The official 4.0.0 through 5.0.1
  servers all serve any number of sessions on one connection, so a
  connection now goes back to the pool after every clean session, as it
  already did on v6. A pooled connection that the server closed while idle
  is now skipped before the next request is written into it. Docker e2e
  runs four pooled sessions per connection against v4.1.1 and v5.0.1.

- **Snell v3–v5 half-close no longer loses the upstream's reply.** After
  the protocol zero chunk, a session without `reuse` also closed the TCP
  write side. The official servers (3.0.1, 4.1.1 and 5.0.1, like 6.0)
  abort the whole session on that FIN, so a reply the upstream sent after
  the client finished writing (e.g. a request/response protocol that
  half-closes) was dropped and the read failed. The zero chunk now ends
  the half-close on every version, and the connection closes when it is
  dropped. Docker e2e now runs bulk echo, a post-half-close reply and UDP
  against official v3.0.1, v4.1.1 and v5.0.1 servers, not only v6.

- **Local resource-exhaustion and wrapped capability dial errors no longer
  dead-mark proxy-group members** — `DialFailureTracker` now walks
  `RelayHopFailed` chains and io-boundary reconstitution instead of only
  matching the top-level error variant: a `NotSupported`/`UdpNotSupported`
  refused at hop N of a chained front, and an `EMFILE`/`ENFILE`/`ENOBUFS`/
  `ENOMEM` raised by a local `socket()` call anywhere in the chain, are
  both recognized as non-health signals and never count toward the
  5-failures-in-5s dead-mark threshold. The `dialer-proxy` io boundary
  (`ProxyDialer::dial_metadata`/`dial_udp_conn`) now preserves the front's
  classification — capability refusals map to `ErrorKind::Unsupported` and
  innermost io errors pass through with their `raw_os_error` intact —
  instead of collapsing everything into an untyped `Other` string, and the
  same preservation was applied at adapter transport boundaries
  (`Shadowsocks` TCP connect/lookup, `TransportChain`/
  `transport_to_proxy_err`, `AnyTls` session setup and TLS-handshake
  hook, `kcptun` session/resolve, SOCKS5 TLS wrap, and Hysteria2
  initial-and-mid-session send/resolve) so a plain un-chained member
  keeps its errno too. Multi-candidate retry loops (direct TCP
  multi-address connect and UDP connect including the chained
  domain-target path, Shadowsocks chained and un-chained UDP
  bind/connect, kcptun endpoint/session, mux stream-open, socket-protect
  TCP host connect, Hysteria2 multi-address dial) now prefer an earlier
  errno-bearing failure over a later context-only one instead of
  last-wins, and errno-less `ErrorKind::OutOfMemory`/`Unsupported` io
  errors classify through the same arms as raw-errno ones. Previously, a local
  fd-exhaustion burst (e.g. a client connection storm under the launchd
  256-fd soft limit) dead-marked every member of a url-test/fallback
  group and collapsed load-balance groups into `NoProxyAvailable` until
  the next probe sweep revived them (issues #663, #668).

- **Snell UDP replies from IPv4-mapped sources are unmapped** — a server
  answering from `::ffff:a.b.c.d` (the v6 server does, for IPv4 targets)
  is now reported as `a.b.c.d`, so the reply source matches the target
  the datagram was sent to.

- **`xhttp-opts.x-padding-bytes` is bounded — a provider node can no
  longer abort the process** (#648): the option parsed any `min-max`
  range into `XhttpConfig` and `connect()` repeated `pad_len` bytes into
  a `String` before the h2 handshake, so a subscription/provider-supplied
  node could request an astronomical padding and kill the daemon on the
  first health check or routed dial (`alloc` failure → abort, or a
  multi-GiB memset → OOM). Both the config parser and
  `xhttp::validate_config` now reject `max` above
  `MAX_X_PADDING_BYTES` (64 KiB — far beyond any real deployment; Xray's
  own default is 100–1000) and `xhttp-opts.headers` /
  `http-upgrade-opts.headers` above `MAX_EXTRA_HEADERS` (64 entries).
  The caps are deliberate hardening divergences from upstream, which
  accepts unbounded values.

- **Hysteria2 `ports` hop lists are bounded** (#648): `HopPorts::parse`
  expanded every `a-b` range into a `Vec<u16>` before deduplicating, so
  a provider-supplied string of repeated `1-65535` ranges amplified ~8
  bytes of config into 128 KiB per range. Expansion now fails once the
  list would exceed the 65535-entry port space, and `ports:` is
  validated the same way at config load (`-t`) instead of only on the
  first dial.

- **Sniffer `sniff.*.ports` lists are bounded** (#648): the same ranged
  expansion primitive — `"0-65535"` becomes a 65,536-entry `Vec<u16>` per
  list, and `sniff:` takes caller-chosen map keys, so a modest `PUT
  /configs` body could demand gigabytes of `u16`s during YAML
  deserialization, before any validation runs. Port lists now fail past
  the 65,536-entry port space, and a counting `visit_map` rejects the
  33rd key *before* its value materializes — the N × 128 KiB transient
  is gone, not just the retained map. `PUT /configs` also routes through
  `parse_raw_yaml` now, picking up the nesting-depth guard and merge-key
  expansion the file-load path always had.

- **`u64`-seconds config fields can no longer overflow
  `Instant + Duration`** (#648): `hysteria2.hop-interval`,
  `proxy-groups[].interval`, `tcp-connect-timeout`, `direct`'s
  `connect-timeout`, `tun.udp-timeout`, and `listeners[].udp-timeout`
  all parsed unrestricted `u64` seconds into `Duration`s consumed by
  `tokio::time::{interval, timeout}` or `Instant + Duration` — absurd
  values panic, and the release profile's `panic = "abort"` turns each
  into a remote-triggered process crash (the same class already fixed
  for provider/rule-provider refresh intervals). Every site now rejects
  values above `meow_common::MAX_DURATION_SECS` (10 years), and
  `hysteria2`'s `HopState` clamps as a programmatic-construction
  backstop. Review follow-ups clamp the residual consumers the parser
  bound can't reach: the health-check loop clamps `interval_secs` at the
  consumer (the `PUT /configs?force=true` degraded-commit path persists
  raw intervals that never passed `build_proxy_layer`), provider
  `health-check.timeout` and the `/connections?interval` query clamp to
  the same ceiling, and `subscription.interval` clamps before its `i64`
  cast so `u64::MAX` can't wrap negative into a refresh-every-poll.

- **`type: http` `headers:` and SIP003 plugin `header=` opts are
  bounded** (#648): both collected arbitrary remote-controlled maps that
  are re-serialized into every CONNECT / upgrade request — the same
  `MAX_EXTRA_HEADERS` (64-entry) bound as `xhttp-opts.headers` now
  applies at parse.

- **`ws-opts.max-early-data` clamps to the conventional 2048-byte
  ceiling** (#648): the transport doc claimed the clamp existed; it did
  not (upstream mihomo also leaves the field unbounded — 2048 is the
  Xray/sing-box convention we now enforce). The value is `min(2048)`
  with a `warn!` at parse and again at connect for programmatic
  `WsConfig`s, and `mux`/`max-early-data` integer fields use `try_from`
  instead of a `as usize` truncation cast.

- **VLESS encryption `padding` can no longer wrap its own cap** (#648):
  `parse_padding` accumulated range endpoints in a plain `i64`, so two
  near-`i64::MAX` segments wrapped `max_len` negative and slipped under
  the 65553 ceiling — the sampled length then fed a `vec![0; len]`
  allocation in `connect`. Endpoints are now required non-negative and
  accumulated with `checked_add`; cumulative gap values are capped at
  `MAX_PADDING_GAP_MS` (60 s) so a hostile schedule can't park a dial.

- **simple-obfs / Snell `host` opts reject control bytes and oversized
  names** (#648): `HttpObfs` wrote `Host: {host}` into the raw request
  verbatim, and `TlsObfs` put the same value into the ClientHello SNI —
  provider-sourced `plugin-opts`/`obfs-opts` hosts were unchecked, so a
  `\r\n` injected extra request lines and a >64 KiB name wrapped the
  SNI length fields. `is_valid_obfs_host` now rejects whitespace/CTL
  bytes and names over 253 bytes, enforced by the SS and Snell parse
  paths at config load and re-checked by `HttpObfs::new`/`TlsObfs::new`
  at wrap time (both are now fallible constructors).

- **Plugin `certificate`/`private-key` file reads are capped** (#648):
  provider nodes may point those opts at local paths; `read_cert_file`
  now refuses files over 1 MiB (real PEM bundles are a few KiB) instead
  of reading unbounded. Whether provider-sourced paths should be
  rejected outright is a separate policy decision — tracked in #648.

- **Health-probe `url` can no longer inject raw bytes into the probe
  request** (#648): `ParsedUrl::parse` emitted `path`/`authority`
  verbatim into `GET {path} HTTP/1.1\r\nHost: …` — a subscription-
  controlled `proxy-groups[].url` (or the `?url=` delay-endpoint
  parameter) containing `\r\n` could append arbitrary request lines and
  headers on the wire. Control and space bytes are now rejected at
  parse.

- **UDP hot loops no longer probe metadata per datagram** (#648): the
  TUN, SOCKS5-UDP, and Shadowsocks-UDP receive loops ran
  `pre_handle_metadata` — a resolver read-lock, fake-IP range check, and
  LRU reverse-lookup — on every datagram before the flow-table lookup,
  even though the verdict was discarded whenever an established flow
  accepted the packet. Each loop now derives the session key cheaply
  first (a lock-free IP-literal fold shared via
  `meow_common::metadata_ip_literal`), hits the live flow directly, and
  runs the probe only on the miss path that is about to create one —
  the shape `tproxy`'s dispatch already had. Fake-IP drop and rewrite
  semantics are unchanged: a stale fake-IP destination still drops before
  a flow spawns, and a still-allocated mapping rejoins its flow via a
  second lookup under the rewritten key.

- **TProxy UDP datagrams ride inline, not on the heap** (#648): both
  directions of the tproxy flow channels copied every packet into a
  fresh `Vec<u8>` (`to_vec()` per datagram). Payloads are now
  `SmallVec<[u8; 1500]>` — stack-inline for a standard MTU, heap only
  for oversized datagrams — matching socks5_udp and shadowsocks UDP;
  per-flow queue byte accounting is unchanged.

- **Test-suite timing flakes removed** (#641): several tests raced
  real-time sleeps against asynchronous cleanup — asserting stream-map
  drain, session death, or port rebind after a fixed 50–300 ms that a
  loaded CI runner can exceed. They now poll bounded: smux/muxcool
  cancel-guard drain, the kcptun dead-session mark, the anytls test
  server's rebind (connect-probe), the shadowsocks obfs plugin dial, the
  anytls fd-leak settle, and the NAT sweeper's drop/exit paths. The
  `touched_sessions_are_kept` test no longer races `touch()` against a
  real-time ticker at all — the sweep decision is exercised directly via
  the extracted `sweep_idle_sessions` with injected activity stamps (a
  deterministic `touch()` refresh test covers the path it vacated). The
  hysteria2 keepalive test shrinks the negotiated idle timeout to 18 s
  (client keepalive is 10 s) instead of sleeping a real 32 s.

- **TUN device-create retries pause between attempts** (#641): the
  retry loop exists to outlast an asynchronously closing stale adapter
  (common on Windows after an unclean shutdown), but ran its five
  attempts back-to-back — racing ahead of the cleanup it was meant to
  wait for. Each failed attempt now waits 500 ms before the next
  (bounded by `TUN_STARTUP_TIMEOUT`).

- **Startup bind/setup failures surface eagerly, not inside detached
  tasks** (#641): the DNS server and the REST API used to bind their
  sockets inside a spawned task, so an `EADDRINUSE`/sandbox-denied bind
  surfaced as one log line while the process kept running with a dead
  endpoint that nothing rebinds until the next `PUT /configs` — and the
  API listener has no rebind path at all. Both sockets now bind eagerly
  in the startup path: `dns.listen {addr}: {e}` and
  `external-controller {addr}: {e}` exit the process non-zero, matching
  how listener address-parse errors already fail fast (a deliberate
  divergence from mihomo's warn-and-continue, recorded in
  docs/migration-from-go-mihomo.md). `ApiServer` gains
  `run_on(listener)` alongside `run()`, mirroring the listener crates'
  split. The same class inside `listeners:` entries is fixed too: the
  Shadowsocks UDP relay socket (`bind_udp`) and the TProxy firewall
  rules + `IP_TRANSPARENT` UDP socket (`prepare`) now run before the
  accept task is spawned — previously their failure dropped the
  already-bound TCP socket with the dead task. Per-listener setup
  failures stay tolerated (`error!` + skip that entry), matching the
  array's one-bad-member semantic; a `dns.listen` set under
  `dns.enable: false` now warns instead of silently doing nothing.

- **Accept/recv loops back off on persistent socket errors** (#641):
  `accept()` and UDP `recv_from` error paths in the mixed, TProxy, and
  Shadowsocks listeners, the SOCKS5-UDP association, and the DNS server
  used to `continue` immediately — under fd exhaustion (`EMFILE`) or a
  wedged socket that hot-spins a worker thread and floods the log (the
  accept loops also churned a wasted inbound permit per iteration). Errors
  now retry with a shared `ErrorBackoff` (10 ms, doubling to a 1 s cap,
  reset on the first success) and log loudly only when a socket-level
  delay engaged. Per-connection errors stay exempt: `ECONNABORTED`, the
  Linux `accept(2)` pending-network-error set (`ENETUNREACH`/`EPROTO`/…),
  and ICMP async errors on UDP recv each consumed a queue entry — real
  progress — so delaying them would only throttle a healthy socket. As a
  side fix the TProxy UDP loop no longer terminates the whole ingress
  path on one transient `ENOBUFS`; it retries with the same backoff.

- **`SUB-RULE,<name>` rejects trailing comma fields** (#625 item 17):
  `SUB-RULE,blk,junk` used to resolve `blk` with the rest silently
  dropped — a typo could name a block other than the intended one. The
  unsupported `SUB-RULE,(cond),name` conditional form already failed
  loudly (undefined block); both now surface a clear "trailing fields"
  error. In lenient `rules:` the line is warn-dropped; in strict mode
  and inside `sub-rules:` bodies it is fatal, matching the existing
  block-parse posture.

- **TProxy TCP path now pre-resolves `dst_ip`** (#625 review): the strict
  `resolve_proxy` match ran without `pre_resolve`, so IP-demanding rules
  (and resolution-gated SUB-RULE blocks) never matched there — a
  pre-existing contract violation, most visible after fake-IP rescue
  clears `dst_ip`. `pre_resolve` now runs before the match, mirroring the
  UDP listeners.

- **SUB-RULE blocks wait for IP resolution** (#625 item 17): upstream's
  `Logic.Match` skips a `SUB-RULE` whose block needs a resolved dst IP
  while the metadata is still unresolved; our `match_metadata` /
  `match_and_resolve` omitted that gate, so an inner domain matcher could
  match early and pre-empt an inner IP rule that would have won after
  resolution. The gate is now applied on both paths.

- **Duplicate leaf `name:` in `proxies:` now warns** (#625 item 7): the
  last-wins semantics (a deliberate divergence from upstream's hard
  error) is unchanged, but the rebinding is logged instead of silently
  dropping the earlier entry.

- **geosite stress test no longer flakes on RSS** (#625 item 18): the
  `ps`-RSS assertion — which counts the whole test process, including
  sibling test threads — is replaced by a counting `#[global_allocator]`
  live-bytes delta with a serialization lane between the two tests.

- **DNS forwarding preserves upstream error responses for non-address queries** —
  TXT, MX, HTTPS, and other non-A/AAAA queries retain the upstream response code
  instead of reporting `NOERROR` for `NXDOMAIN`, `SERVFAIL`, or `REFUSED` replies.
  This also preserves configured `rcode://name_error` nameserver-policy responses
  for non-A/AAAA queries.

- **A non-ECH mid-handshake TLS failure no longer corrupts ECH state**
  (#572). `SSL_get0_ech_retry_configs` is only legal after an
  authenticated `SSL_R_ECH_REJECTED`, but the self-heal path read it on
  any handshake failure when ECH was configured: debug builds hit
  BoringSSL's `assert(0)`, and release builds stored a 5-byte malformed
  placeholder into the layer's ECH config so every subsequent connect
  failed at `set_ech_config_list`. The read is now gated on a real
  mid-handshake `SSL_R_ECH_REJECTED` failure
  (`handshake_failed_ech_rejected`, covered by C17 in
  `boring_tls_test`).

- **Provider-sourced group members are now health-checked** (#543 item 1,
  #555). The periodic sweep and `GET /group/{name}/delay` resolved
  `group.members()` names through the route table, where `use:` /
  `include-all` provider members are not keys, so a `use:`-only
  `url-test` / `fallback` group woke every interval to probe nothing,
  never became `alive`, and the delay endpoint returned `{}` for it. The
  `Proxy` trait gains `member_proxies()`, which every group implements
  over its static members *and* provider slots; both callers probe
  through it. Providers have no scheduled check of their own yet.

- **`RULE-SET` rules now see refreshed rule-provider content without a
  config rebuild** (#553). The rule parser received a snapshot `Arc` of
  each provider's set, so a periodic refresh or `PUT /providers/rules/{name}`
  logged "refreshed: N rules" and bumped `updated_at` while live traffic
  kept matching the startup payload until the next `PUT /configs` or
  restart. `RuleProvider` now implements `RuleSet` by reading through its
  lock, and the parser map (`rule_provider::live_ruleset_map`, replacing
  `snapshot_ruleset_map`) hands rules the provider itself; the DNS
  `nameserver-policy` `rule-set:` matcher reads through the same way
  instead of cloning a snapshot per query. Providers rebuilt by a config
  reload still bypass the API registry (#543 item 2).

- **HTTP/2 transports (gRPC, h2, xhttp) and the h2mux multiplexer now
  advertise 4 MiB per-stream / 16 MiB per-connection receive windows.**
  Every client handshake used h2's defaults, so the download direction of a
  gRPC / h2 / xhttp / h2mux stream stalled every 64 KiB waiting for a
  WINDOW_UPDATE round-trip — a throughput ceiling of roughly 64 KiB per RTT
  (#495 item 12). The windows now match Go's `http2.Transport` defaults,
  which is what mihomo's gun / h2 clients and sing-mux's h2mux client
  advertise; the upload direction is unchanged (bounded by the server's
  window). Per-stream memory stays bounded by the 4 MiB window because
  every read still releases capacity chunk by chunk.

- **Built-in dashboard Overview loads with live traffic streaming.** Consume
  `/traffic` through one reconnecting WebSocket instead of waiting for an
  endless HTTP JSON response. Mode, listeners, and connections load
  independently; changing the API secret refreshes authentication. Add
  dashboard browser and lifecycle regression tests to CI.

- **A deleted subscription's payload could resurrect on a raced
  refresh.** `POST /api/subscriptions/{name}/refresh` and the scheduled
  refresh loop both resolve the URL and fetch before taking the mutation
  lane; if the subscription was deleted meanwhile, the fetched
  proxies/groups/rules were committed unconditionally. The endpoint now
  re-verifies the subscription exists inside the lane and returns 404
  otherwise (409 if the same-name entry was re-added with a different
  URL), and the loop discards the payload on the same recheck. The
  loop also keeps the lane through its disk save so the file's last
  writer follows commit order (issue #543).
- **Concurrent config saves could publish a torn file.** Every writer
  shared the same `{path}.tmp` scratch name, so one save's
  create+truncate could land inside another's `write_all` and the
  victim's `rename` would publish the mixed file. Saves now use a
  unique scratch name per call, and the scratch is swept when the write
  or rename fails so repeated failures can't fill the config dir.
  The same fixed-scratch splice affected rule-provider cache writes
  (`{name}.tmp`), proxy-provider cache writes (not even atomic),
  selector-store persistence (`{path}.json.tmp`), fake-IP snapshots,
  and geodata downloads (`with_extension("tmp")`, which also collided
  for same-stem targets like `Country.mmdb`/`Country.yaml`) — all now
  write through unique per-call scratch names (issue #543).

- **AnyTLS UDP-over-TCP reads poison the conn on an incomplete frame**
  (feature `anytls`). `AnytlsPacketConn::read_packet` consumed the uot
  address + length + payload incrementally under the stream's reader
  mutex — a dropped/cancelled read released the lock mid-datagram and
  every later read silently parsed payload bytes as frame headers, the
  same desync class the trojan/vless poison fixed in #545. The shared
  `PoisonOnIncomplete`/`check_not_desynced` pair now covers `read_packet`
  (with the write side fail-fasting on an already-desynced conn, since
  each anytls write is one atomic frame enqueue and cannot itself tear
  framing) (issue #543).

- **A bare `Fin` before `SynAck` no longer hangs the anytls dial**
  (feature `anytls`). `Session::handle_frame`'s Fin arm evicted the
  stream from `streams`/`stream_receive_tx` but never notified the
  pending synack-waiter — the client keeps `Arc<Stream>` so `synack_tx`
  stayed alive and `synack_rx` pended with no wake of its own (internal
  bound 30 s; the 5 s dial deadline surfaced first). A server that FINs
  instead of SynAck-erroring a refused stream now marks it closed
  locally and wakes the waiter immediately with `StreamClosed`,
  producing a clean dial error (issue #543). The outbound-Fin eviction
  in `process_stream_data` now notifies symmetrically — `open_stream`
  is pub, so an out-of-tree caller can hold a live waiter across a
  local close — and runs after the writer's `select!` so a racing
  session close can no longer drop it mid-eviction. A `SynAck` carrying
  an error payload now evicts and closes the stream too, so callers
  that dropped the receiver no longer leak map entries.

- **Scheduled subscription refreshes no longer reset `select` group
  choices or drop provider-backed group members.** The refresh loop
  rebuilt each fetched candidate with `rebuild_from_raw_with_resolver`,
  which wires no `SelectorStore` — every `select` group in the committed
  config fell back to its first member on each refresh, discarding the
  user's persisted pick until a manual reload rebuilt through the API
  path. `use:`/`include-all` groups now also resolve against the live
  provider registry, keeping provider slot, health, and fetched state
  instead of a detached empty map. The loop now rebuilds via
  `rebuild_from_raw_runtime`, matching `PUT /configs` (issue #543).

- **Geodata DB refreshes now republish the resolver.** When the
  ASN/geosite DB files were replaced on disk, the geodata paths rebuilt
  routing but left the running resolver's `geosite:` nameserver-policy
  matchers bound to the DB generation captured at DNS publish time — a
  `geosite:`-only policy was never republished at all (the
  PUT-vs-candidate input diff does not count geosite keys), and a
  `rule-set:` policy only republished when an unrelated `PUT /configs`
  triggered it. Both geodata commit paths (startup-fetch and the
  periodic auto-update loop) now reparse and republish the resolver
  inside the mutation lane, binding the same live rule-provider map the
  rebuilt rules use (issue #543). The FFI-visible
  `geodata_fetch::run_on_startup` / `auto_update_loop` signatures gain a
  `dns_server` handle parameter for this.

- **`lazy` proxy groups no longer count housekeeping traffic as use.** A
  `lazy` group is only probed after real traffic uses it, but the marker
  distinguishing probe dials (`ConnType::Tunnel`) did not survive two
  internal paths: `dialer-proxy` chained dials rebuilt metadata as
  `ConnType::Inner`, and provider/geodata downloads plus DNS-via-proxy
  exchanges constructed `Inner`/`Http` metadata directly —
  so a `lazy` group referenced as a node's `dialer-proxy` or used for
  downloads was probed every interval forever, silently degrading `lazy`
  to eager. `Metadata` now carries an `internal` flag for housekeeping
  traffic; `TcpDialer::dial`/`dial_addr` take it from the caller's
  metadata and `ProxyDialer` copies it onto the reconstructed metadata
  (as does the relay chain's next-hop rebuild), the internal HTTP fetcher
  and the DNS proxy exchange set it at construction, and group usage
  accounting skips both it and the existing
  `Tunnel` marker via `Metadata::is_internal()`. Mux session-establishment
  dials deliberately stay user-classed — a shared mux conn exists to
  serve user streams regardless of which dial triggered it — and pooled
  kcptun session establishment follows the same rule: it is the only
  dial signal a lazy front hop sees for that chain.

- **`select` and `relay` groups now warn when they carry fields they
  ignore.** Both accept `url`/`interval`/`lazy`/`tolerance`/
  `expected-status` in the shared group shape but run no probe loop, and
  `relay` also dropped `use`/`include-all`/`include-all-providers`/
  `filter`/`exclude-filter`/`exclude-type` silently (upstream relay
  accepts provider members; ours is static-only). Each inert field now
  logs a one-line warning at
  parse — previously `relay` warned on `url`/`interval` only and
  `select` on nothing. The remaining divergences are recorded in
  ADR-0002: upstream sweeps static members of every group type since
  mihomo `90bf158` (v1.18.4), and upstream defaults `lazy: true` while
  meow keeps `false` so existing configs see no idle-traffic change.
  `expected-status` on `load-balance` now reaches its probe loop instead
  of being dropped, and `GET /proxies` reports `expectedStatus` for
  load-balance groups like it already does for `url-test`/`fallback`
  (#555).

- **Duplicate `proxy-groups` names are now a hard error, matching
  mihomo's `proxy group %s: the duplicate name` check.** A group name may
  not collide with a built-in (`DIRECT`/`REJECT`/`REJECT-DROP`/
  `COMPATIBLE`/`PASS`/`PASS-RULE`), a declared `proxies:` entry, or
  another group. Previously the multi-pass
  group build resolved duplicates as "last successful build wins" in the
  registry while parent groups captured member `Arc`s eagerly — a
  same-named group built in a later pass replaced the registry entry
  while already-built parents kept the superseded instance, so
  `proxies["child"]` and `parent`'s member could be two different groups
  (#561).

- **Cyclic `proxy-groups` declarations are now a hard error, matching
  mihomo's `proxyGroupsDagSort` rejection.** The group-membership graph
  is validated on the declared config before construction and reports
  the actual cycle path (`proxy-group cycle detected: A -> B -> A`).
  Previously a cyclic set never satisfied the dependency-aware build
  passes, so the lenient fallback silently dropped the unresolvable
  edges and accepted an order-dependent, truncated graph — e.g.
  `A: [B, DIRECT]` / `B: [A]` could build `A` as `[DIRECT]` only.
  Self-references are rejected the same way. Provider slots
  (`use:`/`include-all`) and `include-all-proxies` resolve to leaf
  nodes only and cannot close a cycle; acyclic forward references with
  missing leaf members keep the lenient #536 behavior (#562).

- **Relay groups can now terminate on real protocol adapters, not just
  `http`/`socks5`/`snell`.** Every hop after the first runs
  `ProxyAdapter::connect_over`, which previously only `direct`, `reject`,
  `http`, `socks5`, and `snell` implemented — a `relay` chain ending on a
  `vless`/`vmess`/`trojan`/`anytls`/`ss` node failed at hop 1 with
  `connect_over not supported`. `connect_over` now means the adapter's full
  post-connect pipeline over the passed stream — its own TLS/WS/obfs stack
  to its own server, then the protocol handshake (mihomo
  `DialContextWithDialer` semantics) — and is implemented by `vless`,
  `vmess`, `trojan`, `shadowsocks`, and `anytls` on top of the existing
  five. Two latent bugs surfaced and were fixed along the way:
  `http`/`socks5` `connect_over` silently skipped the adapter's own TLS
  layer, so a `tls: true` node in a non-first position sent a plaintext
  handshake to a TLS endpoint; and `RelayGroup::connect_over` did not
  resolve group members, so a nested relay holding a selector hit
  `NotSupported` on the group instead of running the selected leaf.
  Nested `relay` groups are now *flattened* into the outer chain at any
  position — the preceding hop dials the inner chain's entry point
  (previously a group member at a non-first position yielded `""`/`0`
  target metadata for the preceding hop). A `dialer-proxy` member whose
  inner outbound is itself a `relay` group is spliced the same way — the
  enclosing chain already defines the path, so the per-outbound dialer is
  not applied again. Expansion deeper than 16 fails the dial outright
  rather than retaining an unexpanded group mid-chain (config resolution
  already guarantees the group graph is acyclic; the bound stops
  pathological hand-built graphs). Hops with an empty
  `addr()` (REJECT, unresolvable groups) are skipped for metadata but
  still run their own `connect_over` so failures stay correctly
  attributed. Boundaries: `hysteria2` stays first-hop-only (QUIC cannot ride a TCP
  stream), `ss` with an external SIP003 plugin fails loudly (the subprocess
  owns its outbound leg), and mux pooling is bypassed on relay hops because
  a relay-supplied stream is single-use. The same fix makes `dialer-proxy`
  work for `anytls`, which previously fell back to the relay wrapper and
  still failed. (#570)

- **The `dialer-proxy` by-name registry no longer pins every superseded
  route generation.** Chained adapters held a strong `Arc` back to their
  build's registry, closing a `registry → proxy map → adapter → registry`
  reference cycle: each config reload leaked the entire previous proxy map
  for the life of the process. The registry cell is now held weakly by the
  adapters and owned per generation by the route table (plus a keepalive in
  rule-provider fetch contexts and the startup `Config`), so a replaced
  generation is freed once its last owner drops — and a chained adapter that
  outlives its generation fails closed instead of silently dialing direct.
  Because a DNS `#name` nameserver snapshots adapters at resolver-build
  time, the resolver is now rebuilt on every API commit / subscription
  refresh whenever either the old or candidate config uses proxy tags — the
  only way to keep its chained upstreams bound to a live generation.
  (#533)

- **Startup prefetch no longer bypasses `dialer-proxy` chains.** The
  pre-registry rule-provider payload prefetch and `ensure_geodata`'s
  download proxy were built by re-parsing raw `proxies:` entries — a
  provider fetch through a chained node egressed without its front hop.
  Both now share one pre-registry proxy layer built by the same code path
  as the runtime map — `dialer-proxy` chains, groups, and GLOBAL included —
  published into a private registry cell for the fetch's duration, so a
  chained or group front hop resolves exactly as it will at runtime. A
  rejected layer aborts the build before any fetch can egress — the same
  validation error the real build would report — and a `proxy:` name the
  layer cannot resolve is skipped and retried against the full registry
  rather than egressing unchained. (#533)

- **`load-balance` groups now balance provider members.** `use:` /
  `include-all` on a `load-balance` group were parsed but dropped with a
  warning — only static `proxies:` entries were balanced, and a
  provider-only group built empty so every dial failed. The group now
  carries the same live `ProviderSlot` set as selector/url-test/fallback:
  provider members join the pick space (statics first, then slot order)
  for both round-robin and consistent-hashing, a provider refresh is
  visible to the next selection without a config reload, and `members()`,
  `alive`, `support_udp`, and delay reporting all see the combined set.
  Load-balance also gains the dial-failure escalation its siblings already
  had: a member that keeps failing dials is marked dead between sweeps,
  complementing the periodic sweep, which probes provider members too via
  `member_proxies()`. (#533)

- **Lazy rule matching no longer warns twice for the same missing
  target.** The two-phase lazy matcher warned inline when a matched rule
  named a missing/dead adapter; when a later rule then demanded IP or
  process enrichment (`NeedsEnrichment`), the strict re-scan warned the
  same match again — two identical warnings per connection. Phase one now
  buffers missing-target matches and emits them only when it reaches a
  final outcome (`Matched`/`NoMatch`); on `NeedsEnrichment` the buffer is
  dropped because the deterministic strict re-scan re-fires each skip
  exactly once. Strict `match_rules` behaviour is unchanged; the buffer
  keeps up to two skips inline, so a dead-target match stays
  allocation-free in the common case. (#533)

- **`PASS`, `PASS-RULE` and `COMPATIBLE` now exist as real built-ins and
  the match loop honours their upstream semantics.** Rules targeting
  `PASS` — or a group whose `unwrap_proxy` chain contains it — are skipped
  silently (mihomo's `continue GetRules`), and inner rules inside a
  `sub-rules:` block resolving to `PASS-RULE` (by name or by adapter type,
  upstream's `CheckPassRule`) skip to the next inner rule. Top-level
  `PASS-RULE` behaves like `REJECT`, and `COMPATIBLE` dials direct while
  carrying its own adapter type, matching upstream. `PASS`, `PASS-RULE`,
  `COMPATIBLE`, and `REJECT-DROP` are filtered out of the auto-created
  `GLOBAL` member list (only DIRECT, REJECT, and user entries seed it);
  `COMPATIBLE` remains usable as a rule target and group member. To support
  side-effect-free chain probing, `ProxyAdapter::unwrap_proxy` gained a
  `touch` flag (upstream `Unwrap(metadata, touch)` parity): `false` peeks
  without advancing round-robin counters or recording usage stats.
  `Rule::match_and_resolve` now takes a `&dyn TargetProbe` — a plain
  `Fn(&str) -> bool` closure still satisfies it (`true` → usable, `false`
  → missing-and-warned). Both are breaking trait changes for external
  implementers. (#533)
- **`dialer-proxy` on provider-sourced nodes is no longer silently ignored
  (issue #489).** Proxy-provider payloads carrying `dialer-proxy` were parsed
  as if the field were absent — the node dialed its server directly, leaking
  past a chain the subscription declared. Provider nodes now get the same
  treatment as static `proxies:` entries: an injected by-name dialer for
  adapter types that support it, the relay-based `DialerProxyAdapter`
  fallback for the rest, re-applied on every provider refresh. The
  provider-level `dialer-proxy` field and `override.dialer-proxy` (mihomo
  `OverrideSchema`) are honoured with upstream precedence — `override` >
  provider > node, the stronger levels writing unconditionally — and a
  malformed `dialer-proxy` value or `override.dialer-proxy` rejects the
  node/provider instead of silently dialling direct. The same discipline
  now covers static `proxies:` entries: values are trimmed (`" front "`
  resolves `front`), `""`/`~` unset the chain and
  `override.dialer-proxy: ""` clears the lower-level chain (mihomo parity),
  and a malformed value under lenient binds a never-resolving target so
  the node fails its dials loudly instead of warn-skipping to direct.
  Payload YAML merge keys
  are expanded so a merged `dialer-proxy` is honoured too. Dialer names resolve against
  the *live* route map at dial time (mihomo's by-name model: top-level
  `proxies:`/`proxy-groups:` entries, not sibling provider nodes) via a
  registry the tunnel republishes on every routing install. A chain that
  would recurse through provider group membership — unknowable to the static
  cycle check — degrades to a named dial error at 16 hops instead of
  overflowing the native stack; the same bound now also guards the
  `DialerProxyAdapter` relay path.

  Breaking for crate consumers: `Config` gains a
  `provider_dialer_registry` field (distinct from the existing
  `dialer_registry` generation cell — this one is the persistent registry
  provider nodes resolve through); `ProxyProvider::new`,
  `load_proxy_providers`, and `parse_proxy_provider_node` take the
  registry/dialer arguments; `rebuild_from_raw_runtime` and
  `subscription_refresh::run_loop` take the registry; `ApiServer::new`
  gains a `provider_dialer_registry` parameter and `routes::AppState` the
  same public field; and `RouteTable::proxies` changes type from
  `HashMap<SmolStr, Arc<dyn Proxy>>` to `Arc<HashMap<…>>` so installs can
  republish by Arc bump. Embedders must additionally wire
  `Tunnel::set_dialer_registry(config.provider_dialer_registry.clone())`
  once at startup — skipping it leaves every provider-sourced `dialer-proxy`
  chain failing closed at dial time.
- **Four queueing/capacity hazards closed across the UDP and DNS hot
  paths.** (a) SOCKS5-UDP session establishment (resolve → route →
  `dial_udp`) no longer runs inline on the association read loop — each
  destination gets a task fed by a bounded per-session queue (64
  datagrams), so one slow destination can no longer stall every other
  destination; per-destination ordering is preserved and the table is
  capped at 1024 sessions with least-recently-active eviction. (b) The
  DNS server replaced its fixed 4-worker pool with answer-inline fast
  paths — hosts, fake-IP, fresh cache hits, and IPv6-disabled AAAA are
  served on the receive loop — plus one task per upstream-bound query
  under a 512-permit semaphore; saturation drops are now counted
  (`BoundDnsServer::dropped_queries`) and warn-logged on a power-of-two
  cadence instead of being silently discarded. (c) The TUN UDP flow
  table is bounded (1024 flows, dead-first then LRU eviction) and
  `dns-hijack` answers are bounded (64 in flight) with locally-decidable
  queries answered inline; live flow occupancy is exposed via
  `TunHandle::udp_flows` / `Tunnel::tun_udp_flow_count`. (d) PROCESS-*
  rule enrichment no longer runs the synchronous `/proc`/`libproc`
  socket scan on Tokio workers — it offloads to the blocking pool, and
  on Linux a 100 ms socket-table cache plus a 1 s inode→process cache
  (4096-entry cap) turn bursts into map hits. (#515)

  Breaking for crate consumers: `TunnelInner::resolve_proxy` and
  `resolve_proxy_lazy` are now `async` (same `Option<ResolvedTarget>`
  return) so PROCESS-* enrichment can offload to the blocking pool;
  `TunHandle` gains a `pub udp_flows` field (breaking struct-literal
  construction) and `TunReady::Ready` is now a struct variant carrying
  it; and `meow_dns::server::LocalAnswer` is newly public for the TUN
  dns-hijack inline-answer path.

- **TLS handshakes no longer fail on multiplexed transports whose
  `poll_flush` pends.** Every TLS-over-mux handshake — AnyTLS, smux, and any
  stream whose `poll_flush` waits on a writer-task acknowledgement — died at
  the first `BIO_flush` with the misleading "TLS handshake failed operation
  would block". tokio-boring's BIO bridge turns `Poll::Pending` into
  `ErrorKind::WouldBlock`, and boring 4.22.0's `BIO_CTRL_FLUSH` handler stored
  the error but never called `BIO_set_retry_write`, so `SSL_get_error` mapped
  a routine retry to fatal `SSL_ERROR_SYSCALL`. Upstream fixed this in
  cloudflare/boring@ed76885, which only the 5.x line ships: #571 first
  carried an in-tree wrapper that reported a pending flush as complete, and
  #572 replaced it with the upstream fix by moving the workspace to boring
  5.2 (quiche 0.30 lifted the `boring < 5` constraint). HTTPS
  URL-test probes over AnyTLS/smux recover (visible symptom: url-test groups
  with `https://` URLs reported nearly all mux members dead while the same
  nodes carried real traffic fine). Regression test:
  `d1_tls_handshake_over_pending_flush_stream`. (#569, #571, #572)

- **Provider `header:` maps now accept mihomo's list form, and rule-providers
  honor `header:` at all.** mihomo types provider headers as
  `map[string][]string`, but meow-rs typed `proxy-providers` `header` as
  `map[string]string`, so a mihomo-style config failed to load with
  `invalid type: sequence, expected a string`; rule providers had no
  `header` key and silently ignored one. Both provider kinds now accept the
  list form (single-string values keep working for meow-rs-legacy configs)
  and send multi-value headers as repeated field lines (RFC 9110 §5.2; meow
  emits every list value, whereas Go's HTTP/1.1 writer special-cases
  `User-Agent` to its first value). Headers apply to rule-provider initial
  load, prefetch, and periodic refresh, and to proxy-provider load (a
  proxy-provider `interval` is parsed but not scheduled, so those providers
  have no periodic refresh yet). A user-supplied `User-Agent` replaces the
  built-in default instead of duplicating it, and reserved/framing header
  names (`Host`, `Connection`, `Content-Length`, `Accept-Encoding`, and the
  rest of the hop-by-hop set) are dropped at emission rather than written,
  mirroring Go `net/http`'s `reqWriteExcludeHeader` — a second `Host:` or
  `Content-Length:` line is a request-smuggling primitive
  (mihomo parity: `component/http/http.go`). Header field names and values
  are validated per RFC 9110 (token-only names, CTL-free values) rather
  than only checking CR/LF/colon, so padded names like `Host ` / ` Host` /
  `Host\t` — which could dodge the reserved-name match and be normalized by
  tolerant intermediaries into a duplicate `Host:` line — are now rejected
  instead of emitted. Note: non-string header values
  (e.g. `header: {X: 123}`) were previously coerced to `"123"` on API-pushed
  configs and are now rejected, matching mihomo.

- **`load-balance` groups are now health-checked, so `url`, `interval`, and
  `lazy` take effect.** A `load-balance` group accepted these fields but never
  ran a health check, so it could keep routing to a dead member. It now joins
  the same periodic sweep as `url-test`/`fallback`: members are probed every
  `interval` seconds (default 300; `0` disables the sweep) against `url`
  (default `https://www.gstatic.com/generate_204`), and `lazy: true` defers
  probing until the group next carries traffic. Two known divergences from
  mihomo remain and are tracked in #555: `lazy` still defaults to `false`
  (upstream `true`, shared with `url-test`/`fallback`), and `select`/`relay`
  members are still not swept. (`use:` / `include-all` provider members were
  ignored with a warning when this landed; they now balance — see the
  provider-members entry above.) See #485.

- Proxy groups declared before their nested groups now retain those forward
  references even when either group also names a missing proxy.

- **Shadowsocks AEAD-2022 UDP now interoperates in both directions**
  (#566). Both the inbound listener and the outbound adapter previously ran
  with an all-zero `UdpSocketControlData`: inbound replies echoed
  `client_session_id = 0` with a zero server session ID (strict clients like
  sing-box reject them), and every outbound datagram repeated
  `client_session_id = 0`/`packet_id = 0`, so a conforming ssserver's replay
  filter dropped everything after the first packet. Inbound relay sessions
  are now keyed by `client_session_id` (SIP022 §3.2.4, matching ssserver's
  `NatKey::SessionId`) with a random non-zero server session ID, a
  session-wide reply packet counter shared across flows, and a per-session
  client packet-ID replay window; outbound associations mint a random client
  session ID, count packet IDs up, and filter replies through
  per-server-session windows. The inbound session table shares the
  listener's `max-connections` bound and retains each session for the spec's
  60-second minimum measured from its last datagram, independent of flow
  liveness; both packet-ID counters are checked (32-bit targets terminate
  the association rather than wrapping), and the outbound reply tracker
  evicts single least-recently-used windows instead of clearing the table.
  Reply headers now carry the responder's real socket address, and malformed
  reply datagrams are dropped per-packet instead of killing the association.

- Hysteria2 authentication no longer advertises HTTP/3 datagrams, preventing
  the server's HTTP/3 receiver from consuming raw QUIC UDP relay packets.
  The TProxy test image now includes the mandatory BoringSSL build toolchain.
- Internal HTTP downloads strip authentication and cookie headers when a
  redirect changes origin, and reject bodies that do not match Content-Length
  before replacing provider caches.
- Hysteria2 bounds queued TCP writes by bytes, retries exhausted QUIC stream
  limits without discarding requests, and propagates terminal stream errors.
  Restored idle keepalive and the remote response wait for `fast-open: false`;
  cancelling authentication or dropping a client releases its driver socket.
- **Auto-created `GLOBAL` selectors now default to the config's primary
  outbound.** Global mode always dispatches through `GLOBAL`, but the implicit
  selector previously sorted every registry key and used the first one when no
  choice was stored. That made global mode silently select `DIRECT` or route
  through an alphabetically-first quota/expiry pseudo-node. The generated
  selector still lists every proxy for mihomo-compatible dashboards, while its
  first member is now the final valid `MATCH` target, falling back to the first
  declared group or leaf proxy. Explicit user-defined `GLOBAL` groups remain
  unchanged.
- **AnyTLS UDP no longer deadlocks against sing-box/mihomo inbounds**
  (#535). sing-box reads the udp-over-tcp request before reporting handshake
  success, so the stream SYNACK is gated on the request arriving — while the
  client waited for SYNACK first and only sent the request lazily with the
  first datagram, leaving both sides waiting until the dial timed out. The
  UoT request is now flushed on the stream-open path, ahead of the SYNACK
  wait (`Client::create_proxy_stream_with_payload`); ordinary TCP streams
  and the vendored server's unconditional-SYNACK shape are unchanged. The
  same ordering fix was applied to the vendored `Client::create_udp_proxy`
  for consistency.

- **`merge_family` no longer revives an expired sibling family.** When a new
  A answer merged into an entry whose AAAA had already expired, the old code
  unconditionally marked AAAA as `queried`, which `family_hit()` then read as a
  fresh `NoData`, suppressing re-resolution of AAAA. The sibling is now only
  carried forward when its own answer is still fresh; an expired sibling stays
  a `Miss` so the resolver re-queries it on demand.

- **`resolve_ips` no longer short-circuits when one family is cached.** A
  single-family cache entry (e.g. A already fresh, AAAA still `Miss`) no longer
  prevents the missing family from being queried. Only already-fresh families
  are dropped from the query set; the missing required family is always
  fetched, preserving `DirectAdapter`'s cross-family fallback.

- **`GET /configs` reports the same `ipv6` default the runtime uses.** The API
  previously reported `ipv6: false` for an unset config while the runtime
  actually queried AAAA anyway, causing UIs/controllers to display a state the
  resolver ignored. Both sides now share `meow_config::effective_ipv6` and
  default to `false` — and the reported value is the one actually enforced.

- **A fast NXDOMAIN no longer suppresses a slow positive answer.** Within a
  single nameserver tier, the first definitive negative (NODATA/NXDOMAIN) is
  now held for a short grace period while the remaining upstreams keep racing;
  a positive answer arriving later always wins. This restores correct
  behaviour for split-horizon / multi-upstream configurations. Network errors
  (`Err`) are not treated as definitive and never short-circuit the pool.

- **Single-flight broadcast misses no longer surface as SERVFAIL.** A
  subscriber that attached just after the publisher sent (and removed its
  inflight slot) previously received `Closed` and could be judged `Failed`.
  `lookup_real_with_ttl` now re-reads the cache on a missed broadcast, so the
  already-merged result is served instead of a transient SERVFAIL.

- **DoH response bodies are now size-capped.** `doh_exchange` previously
  `read_to_end`-ed an unbounded buffer, letting a misbehaving or hostile
  upstream drive unbounded heap growth. Responses are now rejected once they
  exceed the DNS message maximum (65535 B) plus HTTP header headroom.

- **`snapshot()` hides IPs of an expired family.** When one family is still
  fresh and the other has expired, only the fresh family's IPs appear in the
  cache snapshot panel.

- **Hosts-table AAAA answers follow the global `ipv6` switch.** An AAAA query
  for a domain present in the hosts trie is gated by `ipv6` exactly like every
  other AAAA path: with `ipv6: false` it returns NODATA even when the hosts
  file carries an IPv6 address for the domain (the entry remains reachable for
  A queries and for `ipv6: true` configs). This keeps the global toggle a
  single, predictable switch — dual-stack operators who pin addresses in
  `hosts:` must enable `ipv6: true` for the v6 entries to be served.

- **`tun:` parameter changes now restart the running listener.** A `PUT
  /configs` that left `tun.enable: true` untouched but changed `mtu`,
  `auto-route`, `dns-hijack`, the address fields, or the inherited
  `max-connections` cap committed the new raw while the listener kept
  running on the old parameters — the two silently diverged until the next
  restart. The reconcile now diffs the parsed `TunConfig` (not just
  `enable`) and restarts a listener on any semantic difference, alongside
  the existing fake-IP-input trigger; no-op respellings and warn-only
  ignored fields do not bounce the device, a dead-but-enabled listener is
  respawned rather than skipped, and a restart failure rolls `enable`
  back to `false`. `PUT /configs` also validates the `tun:` section at
  admission — an unparsable section is a 400 (bypassed by `?force`)
  instead of being committed and tearing the healthy listener down when
  the restart hits the spawn-side parse error.

- **VMess body ciphers no longer pay for unused key schedules.** Every
  connection built two `BodyCipher` objects — one per relay task — and each
  expanded *both* directions' AEAD key schedules, so four schedules were
  computed and two dropped unused (the boxed AES-128-GCM schedule is the
  expensive half). `BodyCipher` now has directional constructors
  (`new_writer`/`new_reader`); the unbuilt direction is a distinct `Unbuilt`
  variant that hard-errors on misuse rather than passing as the plaintext
  `none` codec. Per-connection cost is halved. (#533)

- **Reloaded `rule-providers` gain or lose their interval refresh task
  without a restart.** Provider refresh loops were spawned once at
  startup over the startup-era registry, so a `PUT /configs` or
  subscription refresh that added, removed, or re-`interval`ed an HTTP
  rule provider never gained or lost its background task. A new
  `RefreshSupervisor` (`meow-config::rule_provider_refresh`) diffs the
  wanted (name → interval) set against running tasks on every commit
  that swaps the registry — spawning missing, aborting removed or
  interval-changed, and reaping dead loops — and each loop resolves its
  provider by name on every tick so it follows registry swaps. Ticks use
  `MissedTickBehavior::Delay`, so a suspend longer than `interval` no
  longer fires a back-to-back refresh storm. A successful `refresh()`
  also writes the provider's payload cache file now, so a `prefer_cache`
  restart loads the newest refresh rather than the initial-load-era
  file; an `interval` beyond ~10 years is warn-skipped instead of
  panicking its task. Embedders: `ApiServer::new` and
  `subscription_refresh::run_loop` each gained a required
  `Arc<RefreshSupervisor>` parameter. (issue #543)

- **The DNS rebuild now shares the commit's prefetched rule-provider
  payload snapshot.** Its parser context was built from an empty payload
  map — blind to `GEOIP`/`GEOSITE`/`IP-ASN` rules that live only inside
  provider payloads — and the private provider load it runs when no
  shared provider map is in hand re-read the same bytes the routing
  rebuild had just fetched, potentially seeing different file content
  mid-commit. `RebuildResult` now carries the prefetched payload `Arc`
  and every commit path (`PUT /configs`, subscription refresh,
  `apply_raw_to_tunnel`) passes it to the DNS rebuild, so both parser
  contexts scan the same bytes and a private load parses the
  commit-consistent snapshot. Embedders: `reconcile_dns_config` and
  `parse_dns_from_raw` gained a `prefetched_payloads` parameter.
  (issue #543)

- **A destination inside the fake-IP range with no live allocation is now
  dropped, not dialed.** A stale fake IP — left in a client's resolver
  cache across a restart, evicted by pool wrap, or hit by a literal
  connect into the range — kept its `dst_ip` through dispatch, so the
  outbound adapter dialed it. Under TUN `auto-route` the whole fake range
  routes back into the device, so that dial re-entered the listener as a
  fresh flow whose own dial looped again, self-saturating
  `max-connections` in milliseconds (issue #618). `pre_handle_metadata`
  now returns a `#[must_use]` verdict: an in-range destination with no
  live pool allocation and no recoverable hostname is dropped (mihomo
  drops the same class in `preHandleMetadata`), while one still carrying
  a real name — listener-supplied or sniffed (`sniff_host`) — clears the
  stale literal and resolves the name. An IP *literal* in `host` is not a
  name: it is folded into `dst_ip` first (`fixMetadata` parity), so a
  domain-typed literal (`CONNECT 198.18.0.9`, SOCKS5 `ATYP_DOMAIN`)
  cannot bypass the check. Unlike upstream, the range check also covers
  the pool gateway/broadcast — upstream's TUN device *is* the gateway;
  ours is a separate subnet, so a gateway dial loops the same way.
  The drop applies uniformly across TUN, TProxy, SOCKS5/HTTP and
  Shadowsocks inbounds — all eight call sites share the same
  `TunnelInner::pre_handle_metadata` entry point.

  Breaking for crate consumers: `TunnelInner::pre_handle_metadata` now
  returns `PreHandleVerdict` (`Continue`/`Drop`) instead of `()`.

- **Sniffer: fragmented TLS ClientHello no longer loses the SNI**
  (#622). The sniffer peeked at the socket once and parsed whatever was
  buffered; a ClientHello split across TCP segments parsed as a
  truncated record and `sniff_host` stayed empty — sniff-based routing
  failed open. The gather now re-peeks (5→50ms poll, bounded by
  `sniffer.timeout`) until the declared record length is buffered or the
  prefix is provably not TLS. Found by the Docker TProxy e2e. (#623)

- **Issue #621 audit: lifecycle races, firewall ownership, and
  load-balance mihomo parity.** A deep audit of the reported findings
  confirmed and fixed: (1) managed TProxy firewall objects are now
  per-instance — nftables `inet meow_tproxy_<pid>_<seq>`, pf anchor
  `com.apple/com.meow.tproxy.<pid>.<seq>` — so a second managed listener
  no longer replaces or deletes its sibling's rules; startup sweeps only
  the legacy shared names and per-instance objects whose owning pid is
  dead or foreign (live/unverifiable processes keep theirs); (2)
  `load-balance` consistent hashing now follows mihomo's `getKey`
  derivation (IP literal verbatim, domain reduced to eTLD+1 via the
  public-suffix list, else `dst_ip`) with FNV-1a-64 + jump hash over the
  full member list, retry `key+1` ×5 then linear scan, and eligibility
  probed against the group's `url:` — plus a single member snapshot per
  pick closes a mid-selection provider-swap race (the prior src-IP
  affinity hashing was a deliberate divergence that full parity
  supersedes; `strategy: ""` maps to consistent-hashing as upstream);
  (3) `select` group persistence serializes writers and re-snapshots
  under the write lock so a slow writer can't publish a stale map last,
  and a failed write leaves the store dirty so an unchanged-value retry
  still persists (same stale-rename class fixed in the fake-IP file
  store); (4) geodata refreshes now parse before committing, then commit
  rules and the DNS resolver with no await between, so cancellation
  can't split the generation — and `publish_dns` installs the new handle
  before aborting the old server so a cancel can't leave zero DNS
  listeners; (5) rule-provider cache writes moved off the async worker
  into the blocking parse lane and are generation-gated so an older
  refresh can't overwrite a newer cache or in-memory ruleset; (6)
  `.{pid}.{n}.tmp` scratch siblings of atomic-write targets are swept
  (older than 1h, or owned by a dead pid) from the selector cache,
  fake-IP store, raw-config saves, rule/proxy-provider caches, and
  geodata writes — SIGKILL leftovers no longer accumulate; (7) an
  oversized AnyTLS UDP datagram drains through an 8 KiB stack buffer
  instead of allocating per datagram; (8) gost-plugin `certificate`/
  `private-key` file paths hot-reload on change (see the Added entry).
  Residual lifecycle bugs fixed along the way: the TProxy UDP reply
  dispatcher is torn down with its listener instead of idling detached;
  KCP `send()` returns `Err(InvalidMss)` instead of asserting on a
  zero MSS; and AnyTLS session `synack_tx`/`close_error` moved to
  synchronous mutexes so close and FIN handling no longer await while
  holding both stream-map write locks. (#621)

- GEOSITE rules no longer demand a local DNS resolution per connection —
  upstream never resolves for a domain-only matcher, so the demand was
  pure latency plus a DNS-leak surface for proxy-bound names. The
  `no-resolve` flag remains accepted but is now vestigial. (#625)

- AnyTLS sessions now arm upstream's `synDone` watchdog — opening a
  stream (`sid >= 2`) on a negotiated v2+ peer starts a 3 s session
  deadline that any SynAck disarms. A peer that answers heartbeats but
  never SynAcks previously stayed pooled and wedged every later dial for
  the full 30 s per-stream timeout; the session is now closed and
  evicted instead. (#625)

- The Shadowsocks UDP listener no longer runs `resolve` → route →
  `dial_udp` → upstream writes inline on the shared socket loop — a
  single slow destination used to head-of-line block decrypt→dispatch
  for *every* SS client (worse than the SOCKS5 case fixed in #619, since
  this socket serves all clients). Each `(peer, target)` flow is now a
  bounded 64-datagram FIFO queue feeding a spawned task that owns
  establishment, ordered writes, and the reply pump; the loop only runs
  the AEAD-2022 session/replay bookkeeping and queues payloads. Flow
  keys now use the unresolved destination (domain-form targets key by
  host), so two names resolving to one address get independent flows —
  same routing semantics, finer dedup. (#625)

- `proxy-providers` entries now honour `interval:` — a per-provider
  background task refreshes the payload on the timer (`http` refetches
  and rewrites the `path:` cache, `file` re-reads), matching mihomo's
  `resource.Fetcher` pull loop. Previously the field was parsed but never
  consumed, so node lists went silently stale until a manual
  `PUT /providers/proxies/{name}` or a restart. A
  `ProxyProviderRefreshSupervisor` reconciles the task set on every
  committed registry swap — providers added, removed, or re-`interval`ed
  by `PUT /configs` or a subscription refresh gain/lose/respawn their
  task without a restart, and a reused provider object keeps its slot,
  health state, and derived group views. Scheduled and manual refreshes
  serialize through the provider's `refresh_lock`. Refresh semantics were
  aligned with upstream's `Update`/`loadBuf` at the same time: a failed
  tick — transport error OR a document-level parse defect (a 200-OK
  captive-portal page no longer empties the provider under lenient mode;
  `strict` still governs per-node leniency) — keeps the last-good node
  list, a byte-identical payload short-circuits before parse so
  `updated_at` tracks real content changes, the `path:` cache is written
  only after a successful parse, and the cache fallback applies only to
  initial acquisition (a failed refresh no longer rewinds the slot to a
  stale on-disk generation). Provider `health-check` blocks now log a
  warning that they are not periodically scheduled (the manual
  healthcheck endpoint and group health checks still consume them).
  Embedders: `ApiServer::new`, `subscription_refresh::run_loop`, and
  `commit_proxy_providers` take a new `ProxyProviderRefreshSupervisor`
  argument, `AppState` gains a `proxy_provider_refresh` field,
  `commit_proxy_providers` additionally takes the candidate's
  `proxy-providers:` declarations and its `registry` parameter changed
  `&DashMap` → `&Arc<DashMap>`, and `ProxyProvider` gained a public
  `acquire_initial` (initial-load acquisition with the on-disk cache
  fallback that `refresh` intentionally skips). (#625)

- Dead and src-axis rules no longer pin `needs_ip_resolution` /
  `needs_process_lookup`. `SRC-IP-SUFFIX` / `SRC-IP-ASN` previously
  demanded a `dst_ip` resolution the match never reads (every
  hostname-bearing flow paid a wasted resolve plus a DNS-leak surface);
  composite rules (`AND`/`OR`/`NOT`/`SUB-RULE`/classical rule-sets)
  leaked the demands of provably-dead children — e.g. an AND tree with a
  dead child, a `GEOIP`/`SRC-GEOIP`/`IP-ASN` payload absent from the
  loaded index, or a `PROCESS-NAME`/`PROCESS-PATH` rule on a platform
  without `find_process`. Such rules are now pruned at compile time and
  each prune is logged (rule type, payload, adapter); dead children stop
  contributing demands to live composites, and a logic tree that folds
  to an unconditional match keeps no demand at all. One intended,
  observable consequence: a dead rule can no longer be the sole demand
  carrier that resolves a hostname a *downstream* `no-resolve` IP rule
  would have matched against — such flows now evaluate the IP rule
  without an address. Rules that merely sniff a `sniff_host` without a
  resolvable `host` also stop triggering a pointless resolution
  attempt (the enrichment input gate now matches the field that
  enrichment actually resolves). `LazyMatchOutcome` is `#[must_use]` —
  dropping a `NeedsEnrichment` silently loses buffered dead-target
  warnings. (#625)

- DNS answers for non-A/AAAA queries (TXT, MX, SRV, HTTPS, …) are now
  relayed from the upstream response instead of being rebuilt from its
  answer section alone. The authority section (negative-cache SOA,
  RFC 2308), additional-section glue (MX/SRV target addresses), and the
  upstream flag word (AA, response code) now reach the client verbatim;
  the rewrites are per-hop identity — transaction id, opcode echoed from
  the request, the question echo, RD/CD echoed from the request,
  `recursion_available` asserted, and EDNS, where the upstream's OPT is
  dropped and a minimal response OPT (flag-day payload 1232, DO echoed)
  is synthesized only when the client query carried one
  (RFC 6891 §6.1.1). The name sent upstream is the wire-faithful
  decoded question name rather than a re-parsed text rendering, so
  labels containing a literal dot or non-UTF-8 bytes reach the
  upstream as the client sent them. AD is forwarded only to clients
  that asked for DNSSEC processing (RFC 6840 §5.8); TSIG/SIG records
  that cannot verify client-side are removed from the additional
  section. Question validity is enforced on both arms before
  dispatch: a stray response packet (QR=1) is dropped silently —
  answering one would ping-pong forever between two forwarding
  resolvers — a non-IN class or non-QUERY opcode gets NOTIMP, and a
  compressed/extended leading QNAME is dropped silently — none of
  which spends an upstream round-trip; error responses carry a
  response OPT when the request had one. On the generic path a packet whose
  declared record counts exceed what the datagram could physically
  contain is FORMERR-ed before the decoder reserves memory for them,
  a malformed packet hickory rejects gets FORMERR, and EDNS version
  negotiation answers BADVERS for `version > 0` (RFC 6891 §6.1.3).
  An extended rcode a non-EDNS client cannot express becomes SERVFAIL
  instead of a misleading low nibble, and an upstream or encode
  failure answers SERVFAIL instead of a cacheable NXDOMAIN. Fake-IP
  `ipv4hint`/`ipv6hint` stripping now also covers HTTPS/SVCB records
  carried in the authority or additional sections, gated per record
  owner in the same wire form the fake-IP pool keys on so non-faked
  names keep their `ipv4hint` (`ipv6hint` is stripped for every owner
  whenever `ipv6` is off, which is the default). The REST API
  `GET /dns/query` route relays
  non-A/AAAA queries through the same path and serializes the upstream
  status, flag word, and all three record sections. (#632)

- Snell UDP-over-TCP writes are now cancellation-safe (#625 items 3/15/16).
  A `write_packet` future dropped mid-frame previously left the AEAD stream
  torn — the next datagram would append after a half-written v3 frame or
  clobber undrained v4 pending bytes, silently desyncing every following
  datagram for the life of the session. The packet conn now poisons on an
  incomplete frame write (the same `PoisonOnIncomplete` pattern as the
  trojan/vless packet conns), so later writes — and reads, since the uplink
  is no longer trustworthy — fail fast and let the tunnel tear the session
  down. The same tear guard covers the non-poll `write_packet_frame` /
  `poll_write_packet_frame` entry points: a fresh frame write on a torn
  stream errors instead of emitting after a torn prefix, while a re-poll
  resuming an in-flight write (the `PacketFrameProgress` resume token) is
  unaffected. `read_packet` also reuses one lazily allocated frame buffer
  per connection instead of allocating a fresh 16 KiB vector per datagram
  (ADR-0008).

- `RULE-SET,<name>,<adapter>,src` is now honoured instead of silently
  ignored (#625 item 11). Upstream mihomo parses an `isSrc` option for
  rule-set entries and the `IP-CIDR`/`IP-CIDR6`, `IP-SUFFIX`, `GEOIP`, and
  `IP-ASN` leaf rules; meow-rs previously parsed the trailing flag but
  still matched `dst_ip`, silently misrouting ported configs. The flag is
  now implemented with upstream `SwapSrcDst` semantics: the provider's
  dst-axis matchers evaluate the source tuple on a swapped metadata view,
  `src` implies `no-resolve` (a source-axis match never demands a `dst_ip`
  resolution it cannot use), and the same trailing `,src` flag is
  accepted on the leaf rules — `IP-CIDR,x,DIRECT,src` is equivalent to
  `SRC-IP-CIDR,x,DIRECT`. `,src` on a `domain`-behavior provider is an
  upstream no-op for matching; meow-rs warns instead of silently ignoring
  it. `src` rule-set entries stay on the rule-IR fallback path because
  the `RuleSetRef` lowering carries only the set handle and cannot
  express the swap. Source-axis `IP-ASN`/`IP-SUFFIX` rules now report
  `SRC-IP-ASN`/`SRC-IP-SUFFIX` via `rule_type()` (upstream parity for
  API `/rules` output), and `AND`/`OR`/`NOT` entries inside a
  `classical`-behavior rule provider payload are parsed instead of being
  warn-dropped — the placeholder adapter splice mangled the
  parenthesised payload before. A `MATCH` entry in a classical payload
  is now rejected for the same reason: it spliced into an always-true
  `FinalRule` and silently made the whole provider match every
  connection; a `MATCH` leg inside `AND`/`OR`/`NOT` is likewise rejected
  at any depth (upstream `payloadToRule` parity), and entries with an
  empty or missing payload (`DOMAIN-SUFFIX,`, `DOMAIN-KEYWORD,`, a bare
  `DOMAIN-KEYWORD`) are rejected in classical sets and logic groups —
  they would otherwise splice into always-true members (an empty
  substring/suffix/regex matches everything). Logic-rule adapter
  selection now mirrors upstream `ParseRulePayload` — the *last* field
  after the parenthesised payload is the target, so a trailing
  `AND,((A),(B)),Proxy,src` resolves adapter `src` (missing → warn +
  skip) instead of either silently routing via `Proxy` on the
  destination axis or folding `Proxy,src` into a dead adapter name.
  `DOMAIN-REGEX` payloads containing commas are rejected inside logic
  groups and classical rule-sets: upstream comma-protects them but our
  grammar cannot, and truncating would silently match a different regex.

- TUN startup is now serialized with `PUT /configs` and rolls back on
  failure (#625 item 4). Initial bring-up waits up to
  `TUN_STARTUP_TIMEOUT` (300 s) for device readiness while holding no
  lock; a concurrent config mutation committed `tun.enable: false` and
  its `stop_tun` no-opped on the still-empty handle slot, so the late
  `Ready` published a live device the committed config said was down —
  the committed config diverged from the running state — and a changed
  `tun:` section left two lwIP generations racing. The Ready arm now re-reads
  the committed config inside the `CONFIG_MUTATION` lane: the handle is
  only stored when the committed section still asks for exactly what was
  built; otherwise the stale listener is torn down (abort + `core_done`,
  same teardown as `stop_tun`) without evicting a successor the mutation
  already installed. Startup failures — `TunReady::Failed`, a dropped
  readiness channel, or timeout — now also roll committed `tun.enable`
  back to `false` (the same rollback `PUT /configs` already had), so the
  stored config never claims TUN is up when nothing runs and a later
  same-config PUT retries off→on instead of early-returning on an
  unchanged diff. The rollback is skipped when a concurrent mutation
  already installed a live listener — that sibling owns the committed
  `tun:` section. A `Ready` whose task exits before publication is
  treated as a startup failure (teardown + rollback) rather than stored
  as a dead handle.
