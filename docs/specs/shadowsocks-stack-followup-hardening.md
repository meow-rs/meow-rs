# Spec: Post-`#1243–#1247` Shadowsocks & Adjacent Stack Follow-Up Hardening

Status: In Progress
Related: [shadowsocks-protocol-hardening.md](shadowsocks-protocol-hardening.md), [transport-layer.md](transport-layer.md), [proxy-mux.md](proxy-mux.md), [ech-utls-design.md](ech-utls-design.md)

## Overview

A follow-up deep review across untouched adjacent modules (`ws.rs`, `mux/{smux,muxcool,client}`, `ech_dns.rs`, `safe_path.rs`, `jls/{mod,auth,tls13}`, `restls/{mod,script,wire}`, `kcptun/mod.rs`, `dialer.rs`) and residual edge cases in `#1243–#1247` identified 29+ concrete defects organized into four PR batches:

1. **Batch 1 — Security, Containment & Secret Hygiene (`meow-config`, `meow-transport`, `meow-proxy`, `meow-app`):**
   - Close `plugin-opts` cert-path sandbox & remote-feed filter bypasses (whitespace-padded YAML keys, unescaped key re-serialization smuggling, non-string array/bool/bare-key values, trailing `\` keys).
   - Harden `safe_path::canonicalize_existing_prefix` to resolve dangling symlinks and fail closed on loops/unreadable ancestors.
   - Enforce WebSocket reserved framing-header rejection and origin-form path checks inside `WsLayer::new`, and route `parse_vmess` WS options through `parse_ws_options`.
   - Enable `shadowsocks/security-replay-attack-detect` + `ReplayAttackPolicy::Reject` on client `ShadowsocksAdapter`.
   - Fail closed on `dialer-proxy` + external SIP003 plugins without relay-fallback subprocess spawning; honor SIP003 escaping in `extract_sip003_plugin_mode`.
   - Redact credentials in strict subscription errors, transport `Debug` impls (`JlsConfig`, `RestlsConfig`, `KcpConfig`, `JlsPluginConfig`), and WS/JLS `debug!` logs; drop failed SS listeners from `named_listeners`.
2. **Batch 2 — Core SS, Mux, Shadow-TLS, Simple-Obfs & KCPTun Concurrency:**
   - Overhead-buffered receive on `SsUdpIo::Raw` (`read_packet` and `poll_read_packet`), empty-write no-op on `SsFast*`, and bounded secondary handshake-drain semaphore in SS listener.
   - Non-blocking `try_send` keepalive in `smux.rs`; opportunistic drain without waker parking + skip-arm error surfacing in `v2ray_plugin/mux_cool.rs`.
   - Shadow-TLS v3 `patch_client_hello` gated on `server_random.is_none()` and fail-closed `dial_v3` on any `as_io_error().is_some()`.
   - `TlsAppDataReader` persistent consecutive empty-record cap and `simple_obfs` immediate write error propagation.
   - `KcpStream` fan-out waker (`record_io::fanout_waker_for`) + graceful `poll_shutdown`, source-filtered `PacketConnSocket` + `UdpTarget::Name` delegation, resilient `AutoTune::find_period` + antipode/stale FEC bounds, and stream-mode `frg == 0` enforcement.
3. **Batch 3 — RestLS & JLS Protocol, Crypto & State Machine:**
   - Reject zero-length `TLS_RECORD_HANDSHAKE` records in all 4 handshake loops; fix Ed25519 (`0x0807`) verification via `verify_oneshot`.
   - Fix `RestlsStream` `write_pending` drain deadlock, `handle_command` stranded `send_buf`, and half-close fake/cover record emission.
   - Bound `KeyUpdate` outbox growth, enforce RFC 8446 §5.1 key-change record alignment and §5.3 checked AEAD counters, omit SNI for IP literals, cap/pre-parse `restls-script`, and wire `Restls`/`Jls` `handshake_over` into `SsCore::tcp_stream_over`.
4. **Batch 4 — ECH DNS, WS/Mux Half-Close, `gost-plugin` & `ss://` Compatibility:**
   - DoH-first ECH DNS with RR validation (`NoError`, `svc_priority != 0`, owner/CNAME match), deduplicated bounded-concurrency lookup with total deadline, empty-string handling, and SS `plugin-opts.ech-opts` support.
   - `mux/muxcool.rs` stall watchdog + `KeepAlive+Data`/`End+Data`/half-close fixes and `mux/client.rs` idle session reaper.
   - `WsStream::poll_shutdown` emits RFC 6455 `Close` and marks `write_closed` (rejecting post-shutdown writes with `BrokenPipe`), so unmuxed WebSocket byte-stream plugins (`v2ray-plugin`, `gost-plugin`, `ech-tls-tunnel`) do not pin tunnel relays for `RELAY_HALF_CLOSE_LINGER` (30 s) on client-initiated closes.
   - `gost-plugin` reload stamp commit only on read success + `stat_in_flight` guard + smux keepalive; strip `:port` from WS authority before TLS SNI; `ss://` share-link integer `mux=<N>` and legacy base64 `/?plugin=` preservation.
