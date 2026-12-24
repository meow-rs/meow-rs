# Spec: VLESS Protocol Hardening and Client/Server Unification (`meow-proxy`, `meow-listener`, `meow-config`)

Status: Implemented
Owner: pm
Related: [proxy-vless.md](proxy-vless.md), [listener-vless.md](listener-vless.md), [listener-vless-reality-v2.md](listener-vless-reality-v2.md), [proxy-mux.md](proxy-mux.md)

## Problem Statement

A full-stack audit of the VLESS outbound adapter, Vision client/server codecs, VLESS post-quantum Encryption, Mux.Cool/XUDP integration, VLESS inbound listener, and YAML/share-link parsers identified 12 concrete bugs and 4 structural asymmetries:

1. **`VisionServerConn` bulk-download `DIRECT` stall (`crates/meow-proxy/src/vless/vision/server.rs`):**
   `prepare_write_frame` requires `final_batch_frame` (`take == buf.len()`) alongside `complete_record_boundary`. Because `FRAME_CONTENT_CAP` is `16384` while a full TLS 1.3 Application Data record is `16406` bytes (`5 + 16384 + 1 + 16`), 32 KiB / 64 KiB relay writes cut mid-record at `16384` and then align at the remaining `22`-byte tail where `take < buf.len()` (`final_batch_frame == false`). The connection stays stuck in `COMMAND_PADDING_CONTINUE` (double TLS encryption plus 900–1400 bytes of Vision padding on every 22-byte tail) for hundreds of megabytes.
2. **Client `VisionConn` enables TLS sniffing and `DIRECT` on `Mux.Cool` / XUDP (`crates/meow-proxy/src/vless_adapter.rs`, `vision/client.rs`):**
   Unlike the server's `VisionServerMode::Xudp`, `VlessAdapter::mux_dial_fn` wraps `Protocol::MuxCool` (including all `dial_udp_vision` associations) in the same TLS-sniffing `VisionConn`. Coalesced `New + Keep(ClientHello)` batches match `contains_tls_client_hello` (`windows(6)`), trapping the session in permanent `CONTINUE` long-padding (since subsequent Mux.Cool frames start with `meta_len`, never `17 03`), or emitting an illegal `DIRECT` if a 16 KiB chunk boundary happens to start with `17 03`, which `VisionServerConn` kills with `InvalidData`.
3. **VLESS Encryption 0-RTT ticket cache never invalidates on connection-close rejection (`crates/meow-proxy/src/vless/encryption/client.rs`):**
   `TicketCache` is only cleared on `decode_header` or `open_ad_in_place` failures. When a server rejects a stale/unknown 0-RTT ticket by closing or resetting the stream before 16 bytes of server random (or before the first record header), the dead ticket remains cached until `expire`, failing every subsequent dial.
4. **Client `VisionConn` raw-write switch lacks outer-TLS flush and terminal-error latching (`vision/client.rs`):**
   Unlike `VisionServerConn`, `VisionConn::drain_pending_write` invokes `enable_inner_raw_write_passthrough()` without first driving `poll_flush(cx)`, and clears `write_padding = false` before verifying the switch with no `write_terminated` latch.
5. **Client `VisionConn` leaks up to ~128 KiB per connection and uses naive substring scanning (`vision/client.rs`):**
   `ServerHelloFilter.buffer` is never cleared after `done` or budget exhaustion; `windows(6)` scans can false-positive on random bytes and fail on fragmented 5-byte reads or split `<6`-byte `ClientHello` writes; `write_padding` has no packet-budget fallback to `END`.
6. **`VisionServerConn::poll_write` never attempts an opportunistic drain (`vision/server.rs`):**
   `poll_write` only copies into `write_frame` and returns `Ready(Ok(taken))` without attempting `drain_pending_write(cx)`, deadlocking any `AsyncWrite` caller that does not call `flush()` before awaiting a reply and adding an extra poll round-trip on every padded frame.
7. **`TlsInspector::observe_client_stream` burns the shared `packets_left` budget after `ClientHelloSniffer` completes (`vision/filter.rs`):**
   Once the 6-byte client prefix is captured, `ClientHelloSniffer::feed` is a no-op, yet `observe_client_stream` keeps decrementing the shared 8-packet budget on every uplink read chunk. Fragmented uplinks can exhaust `packets_left` before the origin's `ServerHello` arrives, preventing `enable_xtls` from latching and causing `VisionServerConn` to reject a valid TLS 1.3 client's `DIRECT` with `InvalidData`.
8. **Config & share-link parsing defects (`crates/meow-config/src/proxy_parser.rs`, `provider_payload.rs`, `lib.rs`):**
   - `parse_vless` `network: ws` hardcodes `extra_headers: vec![]`, checks case-sensitive `"Host"`, and ignores `servername` fallback (diverging from `parse_trojan_ws_options`).
   - `provider_payload::apply_transport` emits `network: "http"` for `type=http` (rejected by `parse_vless`), drops `path`/`host`/`mode` for `type=httpupgrade` and `type=xhttp`/`splithttp`, and `parse_vless` silently treats unknown `security=` values as plaintext.
   - `parse_vless` emits a false plaintext warning when `tls: false` is combined with `encryption: mlkem768x25519plus...`, and its Vision+encryption transport gate permits non-TCP networks (`ws`/`grpc`/`h2`/`xhttp`) while rejecting TCP with `tls: false` + VLESS Encryption.
   - `reality-config.private-key` uses strict `URL_SAFE_NO_PAD` instead of the lenient RawURL base64 decoder used for `reality-opts.public-key` and `encryption` keys (issue #301).
9. **Wire framing, XUDP activity, Encryption framing, and REALITY v2 hot-path issues:**
   - `addr_from_metadata` (`vless/header.rs`) silently emits an invalid 0-byte domain when both `host` is empty and `dst_ip` is `None`, and encodes IP literals in `host` as `ATYPE_DOMAIN`.
   - `VlessConn::poll_read` (`vless/conn.rs`) fast-path version mismatch leaves `response_pos == 0` instead of latching the error state.
   - VLESS Encryption 1-RTT fragmented `ClientHello` (`encryption/client.rs`) sleeps between fragments without flushing each fragment first, and its data phase spawns 3 Tokio tasks + a 64 KiB `tokio::io::duplex` per connection while swallowing write-side `io::Error`s.
   - `vless_xudp` (`meow-listener/src/vless_xudp.rs`) updates `conn_activity` only on uplink frames, not downlink replies.
   - `VlessListener::dial_first_target` / `dial_cover_target` (`meow-listener/src/vless.rs`) calls `local_interface_addrs()` (`getifaddrs()`) + `HashSet` allocation and `resolve_host_all` on every REALITY v2 connection, even when no wildcard listener exists or `dest_host` is an IP literal.

## Design & Contracts

### 1. Vision Server & Shared Filter (`meow-proxy::vless::vision::{server, filter}`)

- **Record-aligned padding termination (`server.rs`):**
  In `VisionServerConn::prepare_write_frame`, drop the `final_batch_frame` requirement: whenever `complete_record_boundary && self.inspector.is_tls()` holds on `content = &buf[..take]`, emit `COMMAND_PADDING_DIRECT` (if `enable_xtls() && raw_write_capable`) or `COMMAND_PADDING_END` immediately and return `Ok(take)`. The caller's next write with `&buf[take..]` drains the frame, flushes outer TLS, switches to raw passthrough (for `DIRECT`), and forwards the remainder unframed.
- **Opportunistic drain in `VisionServerConn::poll_write` (`server.rs`):**
  After `prepare_write_frame(buf)` commits `taken` bytes into `write_frame`, call `drain_pending_write(cx)` once:
  - `Poll::Pending` or `Poll::Ready(Ok(()))` → return `Poll::Ready(Ok(taken))` (frame is committed and either already on the wire or parked for the next write/flush/shutdown).
  - `Poll::Ready(Err(e))` → return `Poll::Ready(Err(e))`.
- **Shared budget protection and ServerHello capacity (`filter.rs`):**
  - `ClientHelloSniffer` exposes `is_complete(&self) -> bool` (`self.found || self.len == self.prefix.len()`). `TlsInspector::observe_client_stream` stops decrementing `packets_left` once `client_sniffer.is_complete()` is true, ensuring fragmented client uplinks never starve downlink `ServerHello` inspection.
  - Raise `MAX_SERVER_HELLO_BODY` from `2048` to `4096` bytes (still fixed stack scratch, zero heap allocation).
  - Expose lightweight `ClientHelloSniffer` / `ServerStreamScanner` reuse helpers (crate-internal) so `vision/client.rs` shares the exact same zero-allocation, record-aligned TLS parser instead of duplicating naive substring scans.

### 2. Vision Client Unification (`meow-proxy::vless::vision::client`, `vless_adapter.rs`)

- **Explicit mode separation (`VisionClientMode`):**
  Add `pub(crate) enum VisionClientMode { Tcp, Mux }`.
  - `VisionConn::new(inner, uuid)` uses `VisionClientMode::Tcp`.
  - `VisionConn::new_mux(inner, uuid)` uses `VisionClientMode::Mux` — used by `VlessAdapter::mux_dial_fn` for `Protocol::MuxCool` (including `dial_udp_vision`) and defense-in-depth sing-mux guard.
  - In `VisionClientMode::Mux`, neither uplink nor downlink sniffs TLS, `write_direct_enabled` never activates, and the first uplink write ends padding with `COMMAND_PADDING_END` (non-TLS padding) so Mux.Cool/XUDP frames can never trap in `CONTINUE` or emit `DIRECT`.
- **Zero-allocation, record-aligned TLS filtering in `VisionConn` (`client.rs`):**
  - Replace `ServerHelloFilter` (`Vec<u8>` + `windows(6)`) and `contains_tls_client_hello` (`windows(6)`) with `TlsInspector` from `vision/filter.rs`:
    - Downlink `Content` bytes feed `inspector.observe_server_stream(chunk)` — fixed stack scratch, exact RFC 8446 extension parsing, zero retained heap buffer. When `inspector.enable_xtls()` becomes true, latch `write_direct_enabled = true`.
    - Uplink writes in `Tcp` mode feed `inspector.observe_client_stream(chunk)` (so even a `<6`-byte fragmented `ClientHello` is recognized across writes rather than prematurely sending `END` on packet 1).
    - Once `inspector.is_tls()` is true, `starts_tls_app_data` (`buf.len() >= 3 && buf[0] == 0x17 && buf[1] == 0x03`) ends padding with `DIRECT` (if `write_direct_enabled && raw_write_capable`) or `END`.
    - If `!inspector.is_tls()` and `client_sniffer.is_complete()` (first 6 bytes are definitely not a TLS `ClientHello`), OR `inspector.packets_left() == 0` without seeing TLS app data on a non-TLS stream, end padding with `COMMAND_PADDING_END` so non-TLS streams terminate padding cleanly on the first packet (matching existing behavior for non-TLS writes `>= 6` bytes, while cleanly supporting `<6`-byte split ClientHello prefixes).
- **Flush before `DIRECT` raw switch + `write_terminated` latch (`client.rs`):**
  - In `VisionConn::drain_pending_write`, when `pending.command == COMMAND_PADDING_DIRECT`, drive `Pin::new(&mut self.inner).poll_flush(cx)` to completion before calling `enable_inner_raw_write_passthrough()`.
  - If `enable_inner_raw_write_passthrough()` returns `false`, set `self.write_terminated = true` (leaving `write_padding` unchanged) and return `Unsupported`. Guard `poll_write`, `poll_flush`, `poll_shutdown`, and `can_split` on `self.write_terminated` identically to `VisionServerConn`.

### 3. VLESS Encryption Poll-Based Stream & 0-RTT Recovery (`meow-proxy::vless::encryption`)

- **Poll-based `EncryptedStream` replacing `spawn_relay` (`client.rs`):**
  - Implement `EncryptedStream` directly over `inner: Box<dyn Stream>` with `AsyncRead + AsyncWrite + Unpin + Send` — zero spawned tasks, zero `tokio::io::duplex` copy/buffer.
  - **Read state machine**: `ServerRandom { buf: [u8; 16], pos }` (0-RTT) → `ServerPadding { buf: Vec<u8>, pos }` (1-RTT, freed once consumed) → `Header { buf: [u8; 5], pos }` → `Body { len, pos }` → `Deliver { pos }` → `Eof` / `Failed`.
    - Clean EOF (`Ok(0)` at `Header { pos: 0 }` after `first_record_ok`) transitions to `ReadPhase::Eof` without affecting the write half (preserving TCP half-close).
    - Mid-record EOF, header decode failure, or AEAD open failure transitions to `ReadPhase::Failed` and returns the real `io::Error`.
  - **0-RTT ticket invalidation**: whenever `!self.first_record_ok`, ANY read error or premature EOF (including `ReadServerRandom` EOF/error, `Header` EOF before the first valid record, `Body` truncation, `decode_header` error, or `open_ad_in_place` error) invalidates `TicketCache` (`cache.lock().expire = None`).
  - **Write state machine**: seals up to `MAX_CHUNK` (8192) bytes per record into a reusable `write_buf` (prepending `pre_write` on the first record, rekeying at `MAX_NONCE`, applying `write_ctr` in `random` mode), immediately attempts `poll_drain_write(cx)` + `inner.poll_flush(cx)`, and tracks `write_needs_flush`.
    - If `inner` backpressures during `poll_drain_write` or `poll_flush`, `poll_read` opportunistically polls `poll_flush_pending_write(cx)` (stashing any write error in `pending_write_err` instead of failing the read path) so accept-semantics transports (`SsFastStream`, TLS, WS) never strand ciphertext tails when the caller calls `read` after `write_all` without an explicit `flush`.
    - Real write-side `io::Error`s are returned directly from `poll_write`/`poll_flush`/`poll_shutdown`.
  - Narrow `crates/meow-proxy/src/lib.rs` `mod tasked_duplex` cfg gate from `any(feature = "vmess", feature = "vless-encryption")` to `feature = "vmess"`.
- **1-RTT fragment flush (`client.rs`):**
  Flush `stream.flush().await` before any non-zero `tokio::time::sleep(*gap)` in the 1-RTT fragmented `ClientHello` send loop.

### 4. Wire Framing, XUDP Activity, and REALITY v2 Target Dial (`meow-proxy`, `meow-listener`)

- **`addr_from_metadata` (`vless/header.rs`):**
  - If `!m.host.is_empty()`: parse `m.host` as `IpAddr` first (encoding `Ipv4`/`Ipv6` on the wire cleanly, matching `muxcool::put_address`), otherwise construct `VlessAddr::domain(&m.host)`.
  - Else if `let Some(ip) = m.dst_ip`: encode `Ipv4`/`Ipv6`.
  - Else: return `Err("vless: metadata has neither host nor destination IP".into())`.
- **`VlessConn::poll_read` sticky fast-path version error (`vless/conn.rs`):**
  When the fast path observes `version != 0x00`, store `this.response_buf = [version, unfilled[1]]` and `this.response_pos = 2` before returning `Err(InvalidData)` so repeated polls consistently report the version mismatch instead of re-reading payload bytes as a header.
- **XUDP downlink activity tracking (`meow-listener/src/vless_xudp.rs`):**
  Pass `Arc<AtomicU>` `conn_activity` into `XudpFlowIo` (or `XudpAssociation`) and call `touch_activity(&conn_activity)` whenever a flow enqueues a downlink reply, matching uplink activity tracking.
- **REALITY v2 cover/dial-first fast paths (`meow-listener/src/vless.rs`):**
  - If `reality.dest_host.parse::<IpAddr>()` succeeds, build the single-element candidate list directly without calling `meow_common::resolve_host_all`.
  - Check whether `endpoints` contains any wildcard bind on `reality.dest_port`; only then read `meow_common::global_host_addr_cache().snapshot()` (zero-allocation `Arc<[IpAddr]>`, treating an empty snapshot conservatively as `None`).

### 5. Config & Share-Link Unification (`meow-config`, `meow-common`)

- **Shared lenient RawURL base64 helper (`meow-config` / `meow-proxy`):**
  Use a single lenient RawURL base64 decoder (`with_decode_allow_trailing_bits(true)`) across `reality-opts.public-key`, `reality-config.private-key`, and VLESS `encryption` keys.
- **Shared WebSocket options parser (`crates/meow-config/src/proxy_parser.rs`):**
  Generalize `parse_trojan_ws_options` into `parse_ws_options(protocol, sni_field, name, ws_opts, server, sni)` behind `#[cfg(any(feature = "trojan", feature = "vless"))]` and use it for VLESS `network: ws` (preserving `extra_headers`, case-insensitive `Host`, `servername` fallback, and header/path/early-data validation).
- **`parse_vless` encryption warning (`crates/meow-config/src/proxy_parser.rs`):**
  Suppress the plaintext warning when `vless_encryption.is_some()` (preserving the existing issue #495 D13e transport gate for Vision + VLESS Encryption).
- **Share-link parser (`crates/meow-config/src/provider_payload.rs`):**
  - In `parse_vless`, validate `security`: `"" | "none"` → plaintext, `"tls" | "reality" | "xtls"` → `tls: true`, any other value → `Err(...)`.
  - In `apply_transport`:
    - Map `"http"` → `network: "h2"` (so `parse_vless` accepts it alongside `h2-opts`).
    - Handle `"httpupgrade"` → populate `http-upgrade-opts` with `path` and `host`.
    - Handle `"xhttp" | "splithttp"` → normalize `network: "xhttp"` and populate `xhttp-opts` with `path`, `host`, and optional `mode`.

## Verification Plan

1. **Targeted unit & integration tests (new regressions for every bug):**
   - `vision/server.rs`: 32 KiB / 64 KiB streaming writes of 16,406-byte full TLS 1.3 records switch to `DIRECT` on the first record boundary without padding 22-byte tails; `poll_write` drains immediately without requiring `flush` to send bytes; fragmented uplink chunks (≥10 reads) do not starve downlink `ServerHello` detection or cause spurious `DIRECT` rejection.
   - `vision/client.rs`: `VisionClientMode::Mux` never triggers TLS sniffing or `DIRECT` even on coalesced `ClientHello` / `ServerHello` / `17 03` payloads; `ServerHelloFilter` replacement allocates zero heap buffers across non-TLS traffic; split `<6`-byte `ClientHello` still enables `DIRECT`; `DIRECT` waits for outer `poll_flush` and latches `write_terminated` on failed raw switch.
   - `encryption/loopback_tests.rs`: 0-RTT server-close rejection immediately invalidates `TicketCache` and next dial recovers via 1-RTT; write-side transport errors surface faithfully; half-close and stranded-tail (`SsFastStream`) tests pass on the poll-based `EncryptedStream`; 1-RTT fragment loop flushes before inter-fragment sleep.
   - `vless/header.rs` & `vless/conn.rs`: empty metadata rejected; IP-literal `host` encoded as IPv4/IPv6; fast-path invalid response version stays sticky on re-poll.
   - `meow-listener` (`vless.rs`, `vless_xudp.rs`): downlink replies refresh `conn_activity`; IP-literal cover target skips DNS and wildcard check uses cached host addrs.
   - `meow-config`: VLESS `ws-opts.headers` preserves custom headers & case-insensitive `Host`; share-link `type=http`, `type=httpupgrade`, `type=xhttp`/`splithttp`, and unknown `security=` cases; `tls: false` + `encryption` + `vision` gating; lenient base64 on `reality-config.private-key`.
2. **Workspace checks:**
   - `cargo fmt --all -- --check`
   - `cargo test -p meow-proxy --all-features --lib` and VLESS/Vision integration tests (`--test vless_integration`, `--test vision_direct_wire`, `--test vision_server_alloc`)
   - `cargo test -p meow-listener --all-features --lib` and `--test vless_listener_integration` and `--test vless_reality_mimic_finished`
   - `cargo test -p meow-config --all-features --lib` and `--test vless_config_test` and `--test vless_listener_config_test`
   - `cargo clippy --all-targets -- -D warnings` (plus feature variants: `--no-default-features --features vless`, `--no-default-features --features vless,vless-encryption`, `--no-default-features --features vless,vless-vision`)
