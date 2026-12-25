# Cross-Protocol Security & Correctness Hardening

Records the security and correctness contracts enforced across non-Shadowsocks protocols, shared transports, inbound listeners, and cross-protocol configuration parsing (following the VLESS, WireGuard, and Shadowsocks hardening series).

## Batch 1 — Config Containment, Fail-Closed TLS Policy & Secret Redaction

1. **Path containment for `geodata.*-path` and `external-ui`**:
   - `geodata.{mmdb-path, asn-path, geosite-path}` and `external-ui` resolve through `safe_path::resolve_contained` anchored to the active `cache_dir` / `resolved_home_dir()` (honoring `SAFE_PATHS` and `SKIP_SAFE_PATH_CHECK`).
   - `PUT /configs` validates both `external-ui` and `geodata` paths before persistence or download.
   - GeoIP MMDB fallback reads in `dns_parser` use `O_NONBLOCK`, post-open `fstat` regular-file checks, and a 128 MiB cap (`MAX_MMDB_FILE_BYTES`).
   - `read_tls_identity_file` verifies `file.metadata()?.is_file()` on the opened file descriptor (no stat-to-open TOCTOU).
   - `safe_path::resolve_home_contained` redacts its input in both warning and error messages.
2. **Fail-closed TLS security policies & strict booleans**:
   - `trojan`, `vmess`, `http`, and `socks5` reject unimplemented TLS policy fields (`fingerprint`, `cert-fingerprint`, `ca`, `ca-str`, `certificate`, `private-key`, `reality-opts`, plus `client-fingerprint`/`alpn` on `http`/`socks5`) instead of silently downgrading to unverified TLS.
   - `trojan` honors `alpn` and `client-fingerprint` (`global-client-fingerprint`); `http` and `socks5` honor `sni`/`servername` when `tls: true`.
   - `tls`, `skip-cert-verify`, `udp`, and `fast-open` reject non-boolean non-null YAML values.
   - `hysteria2` rejects non-string `fingerprint`, rejects `cert-fingerprint`/`ca`/`ca-str`, and accepts only `sha256=`, `sha256:`, or `SHA256 Fingerprint=` prefixes consistently across parser and runtime.
   - `vmess://` and `trojan://` share links fail closed on unsupported `tls`/`security` modes (`reality`) and unsupported certificate pins, and filter empty `alpn` entries.
3. **Credential redaction**:
   - `AnytlsListenerConfig`, `AnytlsUser`, and Hysteria2 config/obfs structs implement manual redacting `Debug`.

## Batch 2 — Hysteria2, MASQUE & TrustTunnel QUIC/UDP Hardening

1. **Hysteria2 receive-window & defragmentation bounds**:
   - `initial/max-stream-receive-window` (max 32 MiB) and `initial/max-connection-receive-window` (max 64 MiB) are enforced at config parse and clamped in `resolve_windows`.
   - `UdpDefragger::feed` enforces `MAX_UDP_SIZE` on single-fragment packets and incrementally across multi-fragment packets, clears redundant `addr` on fragments `1..255`, and caps total buffered defragmentation bytes per session at `256 KiB`.
2. **Hysteria2 Salamander PMTU, varint safety & source filtering**:
   - `max_send_udp_payload_size` subtracts `SALAMANDER_SALT_LEN` (8 B) when obfs is active.
   - `flush_send` treats transient UDP send errors (`EMSGSIZE`, `ENOBUFS`, `WouldBlock`, `Interrupted`) as per-packet drops instead of killing the QUIC session.
   - `hysteria2/proto.rs` validates 62-bit QUIC varints as `u64` before narrowing to `usize` (preventing 32-bit truncation).
   - `hysteria2/driver.rs::accept` drops datagrams from unexpected peers before `obfs.decode` and guards `cmd_rx` with `commands_done`.
3. **Cross-QUIC UDP resilience, failover & validation**:
   - Hysteria2, MASQUE, and TrustTunnel H3 ignore transient ICMP/UDP recv errors (`ECONNREFUSED`, `WSAECONNRESET`, `Interrupted`, `WouldBlock`) on active sessions.
   - TrustTunnel H3 budgets per-peer handshake timeouts across resolved candidate IPs so unreachable addresses fail over cleanly.
   - MASQUE `CapsuleParser` avoids 32-bit `usize::try_from` failures on large skipped capsules; TrustTunnel rejects `dst_port == 0` on `dial_tcp`.

## Batch 3 — AnyTLS & Snell Protocol, Inbound DoS & Async I/O Hardening

1. **AnyTLS inbound DoS & async I/O**:
   - `AnytlsListener` isolates pre-auth TLS/preface handshakes behind a separate non-blocking semaphore (64 concurrent handshakes) so slowloris sockets cannot starve authenticated sessions or block the accept loop.
   - `anytls_uot` enforces session-wide UoT flow count (`MAX_ASSOC_FLOWS = 128`) and shared ingress byte budgets (`4 MiB`) across all UoT streams of one TCP connection, exits immediately if the writer dies, and aborts/bounds writer teardown on malformed packets.
   - `BufferedServerTls::poll_write` returns `Poll::Ready(Ok(0))` when `SslStream::poll_write` returns `Ok(0)` without registering a waker (fixing a lost-waker hang).
   - Rejects `dst_port == 0` on ordinary AnyTLS TCP and UoT destinations; UoT marker matching in `meow-anytls` is case-insensitive and strips trailing dots.
2. **AnyTLS auth, protocol & half-close**:
   - `authenticate_user` and `authenticate_client` compare 32-byte digests in constant time and unconditionally drain `padding0` in bounded chunks before failing auth (closing the early-close fingerprinting/credential oracle).
   - `Session` rejects `Command::Syn` with reserved `stream_id == 0`, requires non-empty parsed `Settings` before enabling SYN admission, and sends `UpdatePaddingScheme` at most once per session; `SessionPool` caps idle sessions at 64.
   - `AnytlsConn`/`AnytlsWriteHalf::poll_shutdown` emits `Command::Fin` (and returns pooled checkouts to idle via `poll_shutdown_pooled`) because AnyTLS has no write-only half-close frame; deferring `Fin` to `Drop` pins tunnel relays for `RELAY_HALF_CLOSE_LINGER` (30 s) and exhausts listener slots under short-lived connections.
   - `AnytlsPacketConn` aligns `MAX_UOT_FRAME` with `MAX_FRAME_PAYLOAD` (`65529`) and classifies oversize packets as per-packet payload-budget errors.
3. **Snell**:
   - `SnellPacketConn::close()` poisons the association and triggers best-effort shutdown of the underlying stream.

## Batch 4 — Shared Transports, HTTP/SOCKS5/VMess/Trojan/Mux & Inbound Listeners

1. **SOCKS5 outbound**:
   - Validates SOCKS5 version bytes on CONNECT, RFC 1929 auth sub-negotiation, and UDP ASSOCIATE replies.
   - Blocks direct (unchained) UDP ASSOCIATE SSRF and host DNS leaks: remote servers cannot redirect direct UDP to loopback/private/link-local addresses or `ATYP_DOMAIN` relays, and LAN servers cannot redirect direct UDP to loopback.
2. **Shared transports (`h2`, `grpc`, `xhttp`, `httpupgrade`, `tls`)**:
   - `h2`, `grpc`, and `xhttp` validate `:authority` and `:path` via `http::uri::Authority`/`PathAndQuery` + `Uri::builder()` (bracketing bare IPv6 and rejecting `@`/`/`/`?`/`#` injection); `H2Layer::connect` and `HttpUpgradeLayer::connect` bound their handshakes with explicit timeouts.
   - `HttpUpgradeLayer::connect` flushes the upgrade request before reading response headers and rejects reserved/framing headers (`Host`, `Connection`, `Upgrade`, `Content-Length`, `Transfer-Encoding`) and non-HTAB ASCII CTLs.
   - `GunStream` caps speculative `pending_frame` pre-allocation at 64 KiB, shrinks oversized buffers after drain, returns `UnexpectedEof` on truncated frames at EOF, handles zero-length reads, caps per-poll writes at 64 KiB, skips zero-capacity grants, and clears h2 reservations on `InvalidInput`.
   - `BoringInner` isolates ECH vs. non-ECH TLS 1.3 session caches via `ConnectorKey.ech_enabled`, refuses to persist ECH `retry_configs` when `skip_cert_verify` is enabled, loads full client certificate chains (`stack_from_pem` + `add_extra_chain_cert`), and verifies cert/key match via `check_private_key`.
3. **HTTP, VMess, Trojan & Mux outbounds**:
   - `HttpAdapter` brackets IPv6 literals in CONNECT targets, rejects empty destinations, rejects non-HTAB ASCII CTLs and reserved/framing headers (`Host`, `Proxy-Authorization`, `Content-Length`, `Transfer-Encoding`), and `parse_http` validates headers at config load.
   - `Vmess` treats authenticated empty AEAD chunks (`len == 16`) as clean EOF, flushes `write_header`, and re-checks `poisoned` after acquiring the writer lock in `VmessPacketConn::close()`.
   - `Trojan` rejects empty destinations on `CMD_CONNECT` and drains oversized UDP frames in bounded 8 KiB stack chunks.
   - `mux`: `PacketWriter` drains polled `offset == 0` frames on stashing transports (`H2Mux`), `yamux::Session` bounds open queues and open timeouts and prunes closed waiters, `h2mux` drops the fixed 5 s post-open response timeout, and `mux::address` unbrackets IPv6 literals and rejects empty hosts.
4. **Inbound listeners & auth**:
   - `http_proxy` flushes rewritten plain-HTTP request heads before entering the relay loop and normalizes case-insensitive URL schemes, `#fragment` stripping, and query-only request targets (`?q=/admin` → `/?q=/admin`).
   - `socks5_udp` enforces a listener-wide active-session ceiling (`MAX_GLOBAL_SESSIONS = 2048`) to bound total 64 KiB reply buffers across associations.
   - `sniffer_quic` coalesces adjacent CRYPTO chunks and caps disjoint chunk count (`MAX_CRYPTO_CHUNKS = 64`).
   - `meow-common::auth::Credentials::verify` scans the full table in constant time without username-existence or password-length short-circuiting.



