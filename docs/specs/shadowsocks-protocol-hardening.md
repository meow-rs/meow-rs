# Spec: Shadowsocks Protocol & SIP003 Plugin Stack Hardening (`meow-transport`, `meow-proxy`, `meow-listener`, `meow-config`, `meow-api`, `meow-app`)

Status: Implemented
Owner: pm
Related: [transport-layer.md](transport-layer.md), [listeners-unified.md](listeners-unified.md), [proxy-mux.md](proxy-mux.md), [ech-utls-design.md](ech-utls-design.md), [vless-protocol-hardening.md](vless-protocol-hardening.md), [inbound-and-feed-hardening.md](inbound-and-feed-hardening.md)

## Problem Statement

A module-by-module audit of the entire Shadowsocks stack (core outbound & fast path, inbound listener, `simple-obfs`, YAML/share-link config & reload, `v2ray-plugin`/`mux.cool`, `gost-plugin`, `ech-tls-tunnel`, `shadow-tls`, `restls`, `jls`, and `kcptun`) identified systemic concurrency, security, protocol-conformance, and hot-path defects across all seven modules:

1. **Systemic split-task waker clobbering across 6 duplex streams:**
   `SsFastStream` and `WsStream` already protect parked write wakers via `FanoutWake`, but `SsConn`, `MuxCoolStream`, `shadow_tls::{FramedStream, VerifiedStream}`, `RestlsStream`, and `JlsStream` all drive pending outbound drains directly from `poll_read` using the reader's `Context`. Under `tokio::io::split` / `copy_bidirectional` / `smux`, socket write backpressure overwrites the inner single-waker write slot with the reader's waker, permanently deadlocking the writer task.
2. **Production replay protection compiled out and active-probing oracle (`meow-listener`):**
   `shadowsocks/security-replay-attack-detect` is enabled only in `[dev-dependencies]`, leaving `Context::check_nonce_replay` a no-op in release builds, and `ShadowsocksListener::new` never enables `ReplayAttackPolicy::Reject`. TCP handshake failures close immediately (classic byte-boundary oracle), while the UDP relay suffers from a sweeper timestamp-underflow race that kills active flows, breaks AEAD-2022 SIP022 §3.2.4 client roaming (`flows` keyed by `peer`), drops Fake-IP reply rewriting, shares a single 4 MiB queue budget across all clients, tears down flows on transient `EMSGSIZE`/`ENOBUFS` errors, and pins 60s session slots on rejected `packet_id == u64::MAX`.
3. **`simple-obfs` server wire incompatibility, false EOF, and broken `AsyncWrite` contract (`meow-transport`):**
   `HttpObfsServer` and `TlsObfsServer` return false EOF when headers arrive separately from payload; `TlsObfsServer` emits a malformed 105-byte `TLS_FAKE_RESPONSE_PREFIX` (breaking C `obfs-local`) and hardcodes offset `135` instead of parsing ClientHello extensions (`0x0023`); all four codecs violate `AsyncWrite` (`pending_input` + `poll_flush` duplicate ciphertext / panic on shorter retry); `TlsObfsServer` pre-allocates 64 KiB on 5 unauthenticated bytes and spins unboundedly on empty records.
4. **Core outbound truncation, replay-window LRU poisoning, and UoT allocation bloat (`meow-proxy`):**
   Chained SS UDP `read_packet` reads ciphertext directly into caller plaintext buffers (truncating AEAD-2022/v1 overhead on 512 B NTP / 4096 B DNS reads); `kcptun` UoT bypasses `SsCore::ss_conn` (exposing first datagrams to `shadowsocks 1.24` silent tail truncation); `SsUdpSession::accept_reply` updates LRU and evicts before `check_and_set` succeeds; `uot::read_uot_payload` holds `[0u8; 8192]` across `.await` inside `#[async_trait]`, inflating every `read_packet` future by 8+ KiB.
5. **Config, share-link, reload, and WS-plugin security / compatibility gaps (`meow-config`, `meow-api`, `meow-proxy`):**
   - `v2ray-plugin` silently ignores `ech-opts`, `fingerprint` (cert pin), `certificate`/`private-key`, `client-fingerprint`, and `alpn = ["http/1.1"]`, and omits a fail-closed `cfg.tls && tls_layer.is_none()` check; `gost-plugin` allows `ech-opts.enable=true` with `tls=false` (and emits literal `"{PLUGIN}"`); relative `path`, bare IPv6 hosts, and Host authority smuggling break or corrupt WS requests across `v2ray-plugin`, `gost-plugin`, and `ech-tls-tunnel`.
   - `gost_plugin::ReloadableTlsInner` has concurrent reload overwrite races and thundering-herd `spawn_blocking` churn; `ech_tls_tunnel` ignores node/global `client-fingerprint`, matches `fingerprint` case-sensitively, and echoes secret `path` in errors.
   - `provider_payload::apply_ss_plugin` turns `tls=false` into `tls: true`, drops `mux=0`/`skip-cert-verify`, and rejects built-in plugins; `serialize_plugin_opts` silently drops malformed `plugin-opts` types and `;`-containing passwords/keys/headers; `PUT /configs` skips SS listener material validation and allows `?force=true` to persist compiled-out `type: shadowsocks` listeners; remote feeds can probe arbitrary host files via `certificate`/`private-key`; `SsListenerConfig` leaks plaintext `password` in `Debug`; `cipher` parsing is case-sensitive and lacks `dummy`/`chacha20-poly1305` aliases.
6. **Shadow-TLS v3 stealth/security breaks and `record_io` waste (`meow-transport`, `meow-proxy`):**
   Wire-patching `ClientHello` causes BoringSSL to emit a cleartext fatal `bad_record_mac` alert on every v3 connection right before `ApplicationData`; TLS 1.2 cover recovery accepts failures before `ServerKeyExchange` verification (active-probe / MITM bypass); `HelloRetryRequest` re-randomizes CH2 `legacy_session_id` (RFC 8446 violation); shared BoringSSL `SessionCache` injects cached tickets that invalidate PSK binders or omit the 32-byte `session_id`; v2 `FramedStream` loses `first_sum` on oversized writes and omits empty-record caps; `record_io` zeroes 8 KiB on the stack twice per record.
7. **RestLS & JLS X.509/signature flaws, shutdown data loss, and per-record AEAD expansion (`meow-transport`, `meow-proxy`):**
   `verify_certificate_chain` omits `X509_PURPOSE_SSL_SERVER`, `PARTIAL_CHAIN`, `set_ip()`, and `NO_PARTIAL_WILDCARDS`; `verify_signature` does not bind `SignatureScheme` to key type/curve (bypassing RFC 8446 §4.4.3 PKCS#1 v1.5 ban); `RestlsStream::poll_shutdown` silently drops `send_buf` and `<`-interrupts deadlock on peer EOF or writes > 256 KiB; empty post-handshake `HANDSHAKE` records bypass `MAX_USELESS_RECORDS`; TLS 1.2 encrypted alerts are rejected prematurely; half-closed `KeyUpdate(1)` breaks reads with `BrokenPipe`; `RecordKey` re-expands AES schedules and heap-allocates tags per record without `Zeroizing`.
8. **KCPTun spurious RTO flushes, `rcvwnd` wraparound deadlock, `mtu_hint`/transient-send failures, FEC bugs, and smux parameter hazards (`meow-transport`, `meow-proxy`):**
   `KcpStream::input_packet` calls `kcp.update()` (flushing RTOs) before feeding ACKs into `kcp.input()`; `wnd_unused()` truncates `rcvwnd=65536` to `wnd=0`; `KcpStream` ignores `SocketIo::mtu_hint()` and kills the smux session on transient `ENOBUFS`; `keepalive >= 30` suicides immediately and unconstrained `smuxbuf` panics 32-bit `Semaphore::new` or deadlocks; `FecDecoder` re-reconstructs completed generations when `ps >= ds` and forgets to reset `newest_shard_id` on autotune; `PacketSink` routes single-owner `&mut self` packets through a `sync_channel` + `Mutex` + double `Vec` copy.

---

## Delivery Plan (5 Focused PR Layers)

Work is organized as five cohesive, independently green commits/PR slices on top of `origin/main` (unified on `refactor/shadowsocks-protocol-hardening`):

| Layer | Scope | Target Crates |
|---|---|---|
| **PR 1** | SS Core Outbound & Fast Path, SS Inbound Listener, Simple-Obfs, Production Replay Protection | `Cargo.toml`, `meow-listener`, `meow-transport` (`simple_obfs`), `meow-proxy` (`shadowsocks_adapter`, `shadowsocks_fast`, `uot`, `plugin_util`) |
| **PR 2** | Config/Share-Link/Reload Hardening, `v2ray-plugin` (`mux.cool`), `gost-plugin`, `ech-tls-tunnel` | `meow-config`, `meow-api`, `meow-app`, `meow-proxy` (`v2ray_plugin`, `gost_plugin`, `ech_tls_tunnel`, `plugin_util`, `shadowsocks_adapter`) |
| **PR 3** | Shadow-TLS v1/v2/v3, `record_io` Zero-Copy & Fan-Out Waker, `TlsConfig::disable_session_cache` | `meow-transport` (`shadow_tls`, `record_io`, `tls/boring_backend`), `meow-proxy` (`shadow_tls_plugin`, `shadowsocks_adapter`) |
| **PR 4** | RestLS & JLS X.509/Signature/State-Machine/Async/Hot-Path Hardening | `meow-transport` (`restls`, `jls`, `tls/boring_backend`), `meow-proxy` (`restls_plugin`, `jls_plugin`) |
| **PR 5** | KCPTun KCP/FEC/Conn/Crypt/Pool Hardening | `meow-transport` (`kcptun`), `meow-proxy` (`kcptun_plugin`) |

---

## Detailed Design & Contracts

### Shared Invariant: Split-Task Waker Preservation (`FanoutWake`)

Any `AsyncRead + AsyncWrite` wrapper whose `poll_read` drives a pending outbound drain (`SsConn`, `MuxCoolStream`, `FramedStream`, `VerifiedStream`, `RestlsStream`, `JlsStream`) must obey:

1. Write-side polls (`poll_write`, `poll_flush`, `poll_shutdown`) store `cx.waker().clone()` in `parked_write_waker` whenever they return `Poll::Pending` waiting on outbound drain (or flow-control hold). When a write-side drain finishes with `Poll::Ready(Ok(()))`, take `parked_write_waker` and wake it if `!w.will_wake(cx.waker())`.
2. Read-side opportunistic drains construct a fan-out waker `(read_waker, write_waker)` whenever `parked_write_waker` is present and distinct from `cx.waker()` (zero allocation on the common single-task path). Whenever a read-driven drain reaches a terminal state (`Poll::Ready(Ok(()))` or `Poll::Ready(Err(_))`), unconditionally wake `parked_write_waker.take()`.
3. `meow-proxy` exposes `FanoutWake` / `drain_fanout_waker` as crate-internal helpers from `shadowsocks_fast` for reuse by `SsConn` and `MuxCoolStream`. `meow-transport` exposes `OutboxDrainWaker` in `record_io.rs` for reuse by `shadow_tls`, `restls`, and `jls` (strictly avoiding forbidden ADR-0001 server-side symbol names).

---

### PR 1: Core SS Outbound, Inbound Listener & Simple-Obfs

1. **Production replay protection (`Cargo.toml`, `meow-listener`):**
   - Add `"shadowsocks/security-replay-attack-detect"` to `listener-shadowsocks` in `crates/meow-listener/Cargo.toml`.
   - In `ShadowsocksListener::new`, construct `Context::new(ServerType::Server)`, call `ctx.set_replay_attack_policy(ReplayAttackPolicy::Reject)`, and wrap in `SharedContext::new(ctx)`.
2. **Active-probing mitigation on SS inbound TCP (`meow-listener/src/shadowsocks.rs`):**
   - Wrap the handshake deadline so that on a non-EOF/non-timeout handshake failure (`Ok(Err(e))` where `e.kind() != UnexpectedEof`), the accepted stream is drained (discarding reads into a small stack scratch buffer) until peer EOF or the remaining handshake timeout expires before closing.
3. **SS inbound UDP relay hardening (`meow-listener/src/shadowsocks.rs`):**
   - Replace manual `now.wrapping_sub(last)` in `run_udp_relay` sweeper with `crate::udp_assoc::elapsed_since(&f.last_activity_ms)` (pairing `Release` stores with `Acquire` loads before `monotonic_ms()`).
   - Key `UdpRelayState::flows` by `(FlowOwner, FlowKey)` where `FlowOwner::Session(u64)` is used for AEAD-2022 (`control.is_some()`) and `FlowOwner::Peer(SocketAddr)` for legacy ciphers. Store `latest_peer: parking_lot::RwLock<SocketAddr>` on `ServerSession`, updated on every replay-validated inbound packet; `reply_task` reads `*s.latest_peer.read()` before each `send_to_with_ctrl`.
   - Adopt `socks5_udp.rs`'s `pre_handle_metadata_with_provenance`: distinguish `FlowKey::FakeIpHost(SmolStr, u16, IpAddr)` and `FlowKey::CacheHitHost(SmolStr, u16, IpAddr)`; restore `fake_ip` (or fallback domain when responder `src` is unspecified) when building `reply_addr` in `reply_task`.
   - Enforce a per-flow queued-byte cap (`FLOW_QUEUE_BYTES = 512 KiB`) alongside a listener-wide cap (`max(4 MiB, max_flows * 64 KiB)` capped sensibly) so one slow client cannot starve all other clients.
   - In `reply_task`, treat transient/per-datagram `send_to_with_ctrl` errors (`WouldBlock`, `Interrupted`, `ENOBUFS`, `EMSGSIZE`, `ProxySocketError::PacketTooLong` / oversized) by logging at `debug!` and `continue` instead of tearing down the flow.
   - In `handle_ss_udp_datagram`, reject `c.packet_id == u64::MAX` before inserting a new `ClientSession`, and reclaim expired sessions (`!session_is_live`) at capacity before returning `Ok(false)`.
   - Sanitize `ServerConfig::new` errors in `bind_udp` with `sanitize_server_config_error`.
4. **Simple-Obfs unification & wire compatibility (`meow-transport/src/simple_obfs/`):**
   - Factor shared `HeaderStripper`, `TlsAppDataReader`, and synchronous-acceptance `WriteBuf` helpers into `simple_obfs/mod.rs` (zero `pending_input`, no duplicate-send or panic hazards, reusing `write_buf` capacity in place, reading 5-byte TLS headers in one `poll_read`, bounded 64 empty-frame budget per poll, returning `UnexpectedEof` on mid-header/mid-frame EOF, clean EOF only at frame boundaries).
   - Fix `HttpObfsServer::poll_read` and `TlsObfsServer::poll_read` false EOF when headers arrive separately from payload.
   - Fix `TLS_FAKE_RESPONSE_PREFIX` to exact 105-byte `obfs-server` layout: 5 B record header (`16 03 03 00 5b`) + 91 B plausible ServerHello (`02 00 00 57 03 03 ...`) + 6 B CCS (`14 03 03 00 01 01`) + 3 B AppData prefix (`17 03 03`).
   - Parse `TlsObfsServer` ClientHello dynamically (validate version/handshake type/lengths, walk extensions TLV for `0x0023`), reject `record_len > TLS_CHUNK_SIZE + 1024`, and cap initial `hello_buf.reserve` to `record_len.min(4096)`.
   - Incremental O(N) `\r\n\r\n` scan in `HeaderStripper` with strict `MAX_HEADER` enforcement; bracket bare IPv6 literals in `HttpObfs` `Host:` header; cap `TlsObfs` first write chunk so `record_len <= 16384`; remove dead `TlsObfs::first_response` and relax `AsyncRead`/`AsyncWrite` bounds to only the trait needed per impl.
5. **Core SS Outbound, Fast Path & UoT (`meow-proxy`):**
   - `SsPacketConn::read_packet` (`SsUdpIo::Chained`): receive into an overhead-sized buffer (`buf.len().saturating_add(1024).min(65536)`), decrypt, then copy `n.min(buf.len())` into `buf`.
   - `SsConn`: preserve parked write waker via `FanoutWake` when `poll_read` drives `poll_send_header`; skip the `shadowsocks 1.24` 8 KiB `FIRST_PAYLOAD_MAX` cap when wrapping `SsFastStream`.
   - `ShadowsocksAdapter::dial_udp` (`PluginKind::Kcptun`): wrap stream via `self.core.ss_conn(stream, target)` instead of raw `ProxyClientStream`.
   - `SsUdpSession`: make `Option<SsUdpSession>` (allocated only for `CipherCategory::Aead2022`); in `accept_reply`, validate `ReplayWindow::check_and_set` *before* mutating LRU `last_used` or evicting oldest entries.
   - `uot::read_uot_payload`: move `remaining > 0` drain into a `#[cold]` async helper so normal `read_packet` futures never embed an 8 KiB array.
   - `SsFastStream::into_split`: if `w.write_bytes()` is `None` in release builds, cleanly clear `wb_headroom`/`wb_recycles` and move any pending payload past headroom into `out_buf`.
   - `shadowsocks_adapter.rs`: use `sip003_opts` in `parse_obfs_opts`; set `tcp.set_nodelay(true)` in `PluginKind::External`; skip empty tokens in `extract_sip003_plugin_mode`; exclude `Kcptun` from `plain_udp_ok` in `support_udp`; eliminate triple boxing in `tcp_stream_over` `Obfs` arm.
   - `plugin_util.rs`: fix `ss-v2ray-plugin` test cfg mismatch, simplify redundant cfg lists, and validate `f.metadata()?.is_file()` after `open()` in `read_cert_file`.

---

### PR 2: Config, Share-Links, Reload & WS Plugins (`v2ray-plugin`, `gost-plugin`, `ech-tls-tunnel`)

1. **Shared SIP003 & WS plugin helpers (`meow-proxy/src/plugin_util.rs`):**
   - Support SIP003 backslash escaping (`\;`, `\=`, `\\`) in `sip003_opts` while preserving unescaped Windows path separators.
   - Add shared `normalize_ws_path` (prepend `/`, empty → `/`, reject control/whitespace chars, redact value in errors), `validate_http_authority` (bracket bare IPv6, reject `/`, `?`, `#`, `@`, whitespace, control chars), `parse_alpn_list`, `parse_header_kv`, and `normalize_ss_cipher` (trim + lowercase, map `dummy` → `none`, `chacha20-poly1305` → `chacha20-ietf-poly1305`).
2. **`v2ray-plugin` & `mux.cool` (`meow-proxy/src/v2ray_plugin.rs`, `mux_cool.rs`):**
   - `MuxCoolStream`: preserve parked write waker via `FanoutWake` on `poll_read`-driven drains, and store `pending_write_err` instead of discarding drain errors.
   - Wire `ech-opts.enable` / `ech-opts.config`, `fingerprint` (cert pin), `certificate`/`private-key`, `client-fingerprint`, and `alpn = ["http/1.1"]` into `V2rayPluginConfig` / `build_tls_layer`; reject `ech-opts.enable` without `tls=true` or without config, and reject `v2ray-http-upgrade=true` fail-closed.
   - Add fail-closed `if cfg.tls && tls_layer.is_none()` check in `handshake_over`, pre-build `WsLayer` once at adapter construction (validating path/authority/IPv6/headers), respect `headers.Host` when `host` is unset, and pass `stream` directly to `tls.connect(stream)` (no double box).
3. **`gost-plugin` (`meow-proxy/src/gost_plugin.rs`):**
   - Reject `ech-opts.enable && !cfg.tls` and empty base64-decoded `ech-opts.config`; fix literal `"{PLUGIN}"` → `format!("{PLUGIN}: ...")`.
   - Thread `client-fingerprint` into `build_tls_layer` and expose `ShadowsocksAdapter::client_fingerprint()`.
   - Add `reload_lock: parking_lot::Mutex<()>` with double-checked stamps and a 1s stat cooldown (`last_checked: Instant`) in `ReloadableTlsInner` to prevent concurrent stale overwrites and per-dial `spawn_blocking` storms.
   - Extract `gost_plugin::handshake_over` and wire `PluginKind::Gost` into `SsCore::tcp_stream_over` (enabling Relay chains); validate WS host authority & IPv6 bracketing.
4. **`ech-tls-tunnel` (`meow-proxy/src/ech_tls_tunnel.rs`):**
   - Case-insensitive `fingerprint` matching (tracking whether explicitly set vs omitted so node/global `client-fingerprint` applies when omitted, removing the copy-pasted false warning in `shadowsocks_adapter.rs`).
   - Redact `path` in config errors; validate `sni`/authority and IPv6 bracketing; pre-build `WsLayer` once at adapter construction; remove double `Box::new(stream)`.
5. **Config parsing, `ss://` share-links, reload & app features (`meow-config`, `meow-api`, `meow-app`):**
   - `provider_payload::apply_ss_plugin`: lowercase keys, parse `tls` as boolean (not `contains_key`), preserve `mux`, `skip-cert-verify`, `mode`, `header`, accept `mode`/`host` aliases for `obfs`, and support all built-in SS plugins.
   - `proxy_parser.rs`: extract `parse_ss`; reject non-string/non-object/non-null `plugin-opts`; warn when `plugin-opts` is set without `plugin`; escape `\`, `;` in `serialize_plugin_opts` values (and error/warn cleanly without silently dropping valid `;`-containing secrets/headers); type-check `udp` strictly; reject empty/whitespace `server`; trim and ASCII-case-insensitively match built-in `plugin` names; apply `normalize_ss_cipher` on both outbound and inbound.
   - Remote feed & local PEM path security: reject non-inline `certificate`/`private-key` on remote HTTP providers & subscriptions (`node_has_plugin_cert_path` alongside `node_selects_external_plugin`); confine local config `certificate`/`private-key` paths via `resolve_home_contained` in `proxy_parser.rs`.
   - `meow-config/src/lib.rs` & `raw.rs`: redact `password` in manual `Debug` for `SsListenerConfig`; make `RawSimpleObfs.enable: Option<bool>` and warn when `mode` is set without `enable: true`; trim & lowercase `simple-obfs.mode`; centralize misplaced SS/opaque listener-key warnings across all listener types.
   - `config_reload.rs`: extend unbypassable compiled-out listener gate to `ListenerSpec::Shadowsocks` (matching startup `ensure_inbounds_supported`) and run SS listener material validation (`validate_listener_material` via registered hook or shared helper) before commit.
   - `crates/meow-app/Cargo.toml`: propagate `"ss", "mux"` on `kcptun` and `"mux"` on `gost-plugin`.

---

### PR 3: Shadow-TLS (v1/v2/v3) & `record_io` Hardening

1. **`record_io.rs` (`meow-transport/src/record_io.rs`):**
   - Eliminate per-loop `[0u8; 8192]` stack zeroing and intermediate copies in `RecordAssembler::poll_fill`: grow `self.rec` directly into initialized spare capacity (`resize` / slice write into `&mut self.rec[cur..want]`).
   - Replace `outbox.make_contiguous()` in `poll_drain_outbox` with writing `outbox.as_slices().0` directly in the loop.
   - Add `OutboxWaker` (parked write waker + `FanoutWake`) for split-task safety across `shadow_tls`, `restls`, and `jls`.
2. **Disable shared session cache for Shadow-TLS (`boring_backend.rs`, `shadow_tls_plugin.rs`):**
   - Add `pub disable_session_cache: bool` on `TlsConfig` (skipping `offer_cached_session` and setting `VERIFY_OVERRIDE` ex_data so tickets are neither offered nor deposited). Set `disable_session_cache: true` in `shadow_tls_plugin::tls_config_for`.
3. **Shadow-TLS v3 stealth, security & RFC 8446 fixes (`meow-transport/src/shadow_tls.rs`):**
   - Drop outbound `RECORD_ALERT` records in `HandshakeShim::poll_write` (`Mode::V3`) once `v3.authorized` is true (never emitting cleartext `bad_record_mac` onto the wire or into `V3Parts::outbox`).
   - Track `client_ccs_sent: bool` on `V3Handshake` (set when BoringSSL emits outbound `ChangeCipherSpec` `20`) and require `state.client_ccs_sent` on the TLS 1.2 recovery path in `dial_v3`, preventing unauthenticated active-probers from bypassing `ServerKeyExchange` verification.
   - Save `patched_sid: Option<[u8; SESSION_ID_LEN]>` on CH1; on HRR CH2, overwrite `legacy_session_id` with the saved `patched_sid` instead of re-randomizing (RFC 8446 §4.1.2/§4.1.4).
   - Fix `rewrite_sh_session_id_echo` to adjust the 3-byte handshake length relatively from `orig_hs_len`.
4. **Shadow-TLS v2/v3 data-plane hardening (`shadow_tls.rs`, `shadow_tls_plugin.rs`):**
   - Wire `OutboxWaker` into `FramedStream` and `VerifiedStream` so `poll_read` never clobbers a parked writer's waker.
   - In `FramedStream::poll_write`, chunk the first write at `MAX_CHUNK - V2_SUM_LEN` before taking `first_sum` (eliminating `first_sum` loss and >16 KiB first records).
   - Add `MAX_USELESS_RECORDS` (`32`) bound to both `FramedStream` and `VerifiedStream`, and enforce 5-byte `header_gate` validation in `VerifiedStream::poll_read` (rejecting invalid record type, version `!= [3, 3]`, or `RECORD_APPDATA` with `len < HMAC_LEN` before buffering payload).
   - Add `shadow_tls_plugin::handshake_over` and wire `PluginKind::ShadowTls` into `SsCore::tcp_stream_over`; clear `verify_name`/`cert_pin` on explicit empty opts.

---

### PR 4: RestLS & JLS Hardening

1. **Shared hardened X.509 verifier & key-type-bound signature verification (`tls/boring_backend.rs`, `restls/tls13.rs`, `restls/tls12.rs`):**
   - Expose a crate-internal `verify_x509_chain_der(certs, name, policy)` helper in `tls::boring_backend` applying `X509_PURPOSE_SSL_SERVER`, `X509_TRUST_SSL_SERVER`, `NO_PARTIAL_WILDCARDS`, `set_ip` vs `set_host`, `PARTIAL_CHAIN | TRUSTED_FIRST` for CA pins, distrust callback, and rejecting empty `name` whenever verification is enabled. Call it from `restls::tls13::verify_certificate_chain`.
   - In `verify_signature`, enforce `pkey.id()` and EC curve NID matching `scheme` (`Id::RSA` for `0x0804..=0x0806` & `0x0401`/`0x0501`/`0x0601`; `Id::EC` + P-256/P-384/P-521 for `0x0403`/`0x0503`/`0x0603`; `Id::ED25519` for `0x0807`), closing the TLS 1.3 PKCS#1 v1.5 bypass. In `tls12.rs`, enforce leaf cert key type matches the negotiated `ECDHE_RSA` vs `ECDHE_ECDSA` cipher suite.
2. **Async duplex, shutdown & DoS fixes (`restls/conn.rs`, `jls/conn.rs`):**
   - Wire `record_io::OutboxWaker` into both `JlsStream` and `RestlsStream` (covering `poll_write`, `poll_flush`, `poll_shutdown` backpressure drains and `write_pending`).
   - In `RestlsStream`: return `BrokenPipe` on write after `sent_close_notify`; accept partial writes up to `SEND_BUF_CAP - send_buf.len()` while `write_pending`; clear `write_pending` and wake `blocked_write_waker` on peer EOF (`Ok(None)` or `close_notify`); flush `send_buf` in `poll_shutdown` before emitting `close_notify` and TCP FIN.
   - Reject zero-length post-handshake `TLS_RECORD_HANDSHAKE` records (RFC 8446 §5.1) and advance `useless_records` by `consumed.max(1)` in both `JlsStream` and `RestlsStream`.
   - Gate early `TLS_RECORD_ALERT` rejection in `RestlsStream::process_record` on `!self.tls12_gcm` so encrypted TLS 1.2 `close_notify` surfaces clean EOF and warning alerts work.
   - Suppress `KeyUpdate(0)` response writes after `sent_close_notify` (still rotating read keys) so half-closed reads never abort with `BrokenPipe`.
   - Enforce `len == 1 && msg[4] <= 1` on `KeyUpdate` in `RestlsStream::handle_cover_handshake` (using `VecDeque` + `pop_handshake_message`), and skip sending cover `KeyUpdate(0)` when `self.authed`.
3. **TLS 1.2 & parser hardening (`restls/tls12.rs`, `restls/tls13.rs`, `restls_plugin.rs`, `jls_plugin.rs`):**
   - In `tls12.rs`: reject CCS while `!msgs.is_empty()`; require `TLS_RECORD_HANDSHAKE` post-CCS; reject duplicate or non-empty `ServerHelloDone`; remove misplaced pre-CKE `NewSessionTicket` handling; reject trailing handshake bytes after `ServerHelloDone`; reuse `tls13` byte helpers instead of duplicating them.
   - Tighten SNI (`u16::MAX - 5`) and ALPN (`u16::MAX - 2`) length bounds, check `exts.len() <= u16::MAX` in `tls12`, enforce `pos == slice.len()` and reject duplicate extensions in `ServerHello` / `SKE` / `Certificate` / `CertificateVerify`.
   - Clear `restls_script` / `verify_name` / `cert_pin` on explicit empty values in `restls_plugin::parse_opts`.
4. **Hot-path performance & secret hygiene (`restls/tls13.rs`, `restls/conn.rs`):**
   - Cache the initialized AEAD cipher enum on `RecordKey` (rebuilt only on `new`/`rekey`), wrap traffic secrets/keys in `Zeroizing<Vec<u8>>`, and use `[u8; 16]` stack tags instead of per-record `Vec<u8>`.
   - Make `CoverCipher::seal` return `io::Result<Vec<u8>>` rather than silently truncating on error.

---

### PR 5: KCPTun Transport & Plugin Hardening

1. **KCP clock & flush ordering (`meow-transport/src/kcptun/kcp_go.rs`, `conn.rs`):**
   - Add `pub fn set_current(&mut self, current: u32)` on `Kcp`, and seed `kcp.update(now_ms())` once in `KcpStream::connect`.
   - Call `self.kcp.set_current(now_ms())` in `input_packet`, `poll_write`, and `poll_flush`, reserving `kcp.update(now)` strictly for `pump()` (using one captured `now = now_ms()` per `pump()` call) so ACKs are always processed before RTO flush decisions.
2. **Window bounds & arithmetic safety (`kcp_go.rs`, `conn.rs`, `kcptun_plugin.rs`):**
   - Clamp `Kcp::wnd_unused()` to `.min(u16::MAX as u32) as u16`; cap `rcv_wnd` to `u16::MAX as u32` in `set_wndsize` (and reject `> u16::MAX` in `kcptun_plugin::parse_opts`); use `saturating_mul` for `inbox_cap`.
3. **MTU hint & transient UDP send resilience (`conn.rs`):**
   - Clamp MTU in `KcpStream::connect` to `socket.mtu_hint().unwrap_or(MTU_LIMIT)`.
   - In `pump()`, handle recoverable UDP `poll_send` errors (`WouldBlock`/`Interrupted` → retry later; `ENOBUFS` → drop datagram and break so KCP retransmits) instead of terminating the smux session.
4. **Smux parameter validation & pool fallback (`kcptun_plugin.rs`):**
   - Scale `keepalive_timeout` to `SMUX_KEEPALIVE_TIMEOUT.max(keepalive.saturating_mul(3))` when `keep_alive > 0` (and validate non-overflowing duration).
   - Validate/clamp `smuxbuf` to `[u16::MAX as usize, tokio::sync::Semaphore::MAX_PERMITS]` so 32-bit targets never panic and frames never deadlock the receive budget.
   - In `KcptunClient::pick`, when `pool` already has usable sessions and `conn > 1`, use `dial_lock.try_lock()` so concurrent callers keep using live sessions while one refills, and fall back to a live pooled session if refill dialing fails.
5. **FEC decoder & hot-path allocation removal (`fec.rs`, `conn.rs`, `crypt.rs`):**
   - Add `completed: bool` on `ShardSet` to skip trailing parity shards after generation completion and avoid duplicate RS reconstructions when `ps >= ds`; count `num_data` before allocating/copying so the lossless fast path performs zero temporary allocations.
   - Reset `newest_shard_id = f.seqid() / self.shard_size as u32` whenever autotune changes `shard_size`.
   - Fix `poll_inbound` readiness handling after `RX_BUDGET` zero-length datagrams.
   - Expose `Kcp::output_mut(&mut self) -> &mut Output` and replace `sync_channel` + `Mutex` in `PacketSink` with a plain `VecDeque<Vec<u8>>` pre-reserving `crypt_hdr + fec_hdr` prefix space; switch `Crypt::AesGcm` to `AeadInPlace` and operate in-place on `udp_buf` on decrypt.

---

## Verification Plan

Each PR layer must pass before moving to the next, followed by a full-diff self-review and workspace verification pass:

1. **Per-PR regression tests** covering every bug listed above (including replay rejection in production-like non-dev config, split-task waker concurrency under simulated write backpressure for all 6 streams, `obfs-local` wire vectors, Fake-IP & roaming UDP flows, chained 512 B NTP UDP reads, ECH/cert-pin fail-closed tests, Shadow-TLS v3 zero-alert / TLS 1.2 SKE rejection / HRR / session-cache tests, RestLS/JLS X.509 EKU/intermediate-CA/IP-SAN/signature-binding/shutdown tests, KCPTun ACK-before-RTO / `rcvwnd=65536` / `mtu_hint` / `ENOBUFS` / FEC autotune & `ps >= ds` tests).
2. **Mechanical invariant & feature-matrix checks:**
   - `cargo fmt --all -- --check`
   - `cargo test -p meow-transport --all-features --test crate_invariants_test`
   - `cargo test -p meow-transport --all-features --lib` + `--test shadow_tls_test` + `--test restls_e2e`
   - `cargo test -p meow-proxy --all-features --lib` + `--test v2ray_plugin_integration` + `--test gost_plugin_integration` + `--test kcptun_e2e`
   - `cargo test -p meow-proxy --no-default-features --features ss-v2ray-plugin --lib` (and `--features ss`, `--features ss,ss-obfs`, `--features shadow-tls`, `--features restls`, `--features jls`, `--features kcptun`, `--features gost-plugin`, `--features ech-tls-tunnel`)
   - `cargo test -p meow-listener --all-features --lib` + `--test ss_listener_integration`
   - `cargo test -p meow-config --all-features --lib` + `--test config_test`
   - `cargo test -p meow-api --all-features --lib` + `--test api_test`
   - `cargo clippy --all-targets --all-features -- -D warnings`
